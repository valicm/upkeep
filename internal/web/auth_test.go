package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/auth"
	"github.com/valicm/upkeep/internal/model"
	"github.com/valicm/upkeep/internal/report"
	"github.com/valicm/upkeep/internal/store"
)

var loginNow = time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)

// signedIn is a dashboard with login and actions, a user "alice" who signed in, and a system
// "web1" that allows a restart and a reboot.
func signedIn(t *testing.T) (http.Handler, *http.Cookie, *store.SQLite) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "upkeep.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, pub := action.NewKey()
	st.SaveReport(ctx, &report.Report{Schema: 1, System: report.System{Name: "web1", Kind: "linux", Source: "agent"}, Sent: loginNow,
		Actions: &report.Actions{Units: []string{"caddy.service"}, Reboot: true, Keys: []string{"ed25519:someone else's"}}}, loginNow)
	st.AddUser(ctx, "alice", loginNow)
	token := auth.NewToken()
	st.CreateSession(ctx, store.Session{IDHash: auth.HashToken(token), User: "alice", CSRF: "form-token", Created: loginNow, LastSeen: loginNow})
	st.AddAction(ctx, action.Action{ID: "a1", System: "web1", Kind: action.RestartUnit, Target: "caddy.service", RequestedBy: "alice<&>",
		Issued: loginNow, Expires: loginNow.Add(action.Lifetime)})
	st.Audit(ctx, store.AuditEntry{At: loginNow, User: "<alice>", Address: "192.0.2.1", Event: "sign-in", Detail: "a & b"})

	h := Handler(Options{Store: st, Policy: model.DefaultPolicy(), Now: func() time.Time { return loginNow }, Version: "test",
		Login:   Login{Accounts: st},
		Actions: Actions{Queue: st, Key: pub}})
	return h, &http.Cookie{Name: sessionCookie, Value: token}, st
}

func getAs(h http.Handler, c *http.Cookie, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// Every new page is well-formed, whatever the data in it, and carries the policy that lets its
// forms post here and nowhere else.
func TestLoginPagesAreWellFormed(t *testing.T) {
	h, cookie, st := signedIn(t)

	token := auth.NewToken()
	st.SaveEnrolment(context.Background(), store.Enrolment{TokenHash: auth.HashToken(token), User: "bob", TOTPSecret: auth.NewTOTPSecret(), Expires: loginNow.Add(time.Hour)})
	st.AddUser(context.Background(), "bob", loginNow)

	for _, c := range []struct {
		target string
		cookie *http.Cookie
		want   []string
	}{
		{"/login", nil, []string{`name="password"`, `name="code"`}},
		{"/enrol/" + token, nil, []string{"<svg", `autocomplete="new-password"`, `href="otpauth://totp/upkeep:bob?`, "as <strong>bob</strong>"}},
		{"/systems/web1", cookie, []string{`id="actions"`, "caddy.service", "does not trust this hub", "Sign out"}},
		{"/systems/web1/actions/new?kind=reboot", cookie, []string{`name="code"`, `value="form-token"`}},
		{"/systems/web1/actions/new?kind=restart-unit&target=caddy.service", cookie, []string{"systemctl restart caddy.service"}},
		{"/activity", cookie, []string{"Restart unit", "sign-in", "a &amp; b"}},
		{"/", cookie, []string{`href="./activity"`}},
	} {
		rec := getAs(h, c.cookie, c.target)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: %d\n%s", c.target, rec.Code, rec.Body.String())
			continue
		}
		body := rec.Body.String()
		parsePage(t, body)
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %s", c.target, w)
			}
		}
		if c.cookie == nil && strings.Contains(body, "Sign out") {
			t.Errorf("%s: nobody is signed in, and it offers to sign out", c.target)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
			t.Errorf("%s: policy %q", c.target, csp)
		}
	}
	// A pending action shows its cancel button, and the data is escaped.
	body := getAs(h, cookie, "/systems/web1").Body.String()
	if !strings.Contains(body, "actions/a1/cancel") || strings.Contains(body, "alice<&>") {
		t.Errorf("the actions list: cancel %v, escaped %v", strings.Contains(body, "actions/a1/cancel"), !strings.Contains(body, "alice<&>"))
	}
	// What the latest report does not allow has no confirm page.
	if rec := getAs(h, cookie, "/systems/web1/actions/new?kind=os-upgrade"); rec.Code != http.StatusForbidden {
		t.Errorf("an action the report does not allow: %d", rec.Code)
	}
}

func TestClientAddress(t *testing.T) {
	d := &dashboard{opts: Options{Login: Login{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}}
	for _, c := range []struct {
		remote, forwarded, want string
	}{
		{"192.0.2.7:4000", "203.0.113.9", "192.0.2.7"},                // not a proxy: its header is ignored
		{"10.1.2.3:4000", "203.0.113.9", "203.0.113.9"},               // a proxy names the visitor
		{"10.1.2.3:4000", "198.51.100.1, 203.0.113.9", "203.0.113.9"}, // the last hop it added, not one the visitor wrote
		{"10.1.2.3:4000", "203.0.113.9, 10.9.9.9", "203.0.113.9"},     // proxies in a row
		{"10.1.2.3:4000", "", "10.1.2.3"},                             // no header
		{"10.1.2.3:4000", "not an address", "10.1.2.3"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.remote
		if c.forwarded != "" {
			req.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := d.clientAddress(req); got != c.want {
			t.Errorf("%s with %q: %s, want %s", c.remote, c.forwarded, got, c.want)
		}
	}
}

func TestQRCode(t *testing.T) {
	svg := string(qrSVG(auth.TOTPURI("upkeep", "alice", auth.NewTOTPSecret())))
	if !strings.HasPrefix(svg, "<svg") || !strings.Contains(svg, "M") || strings.Contains(svg, "otpauth") {
		t.Errorf("qr: %.80s", svg)
	}
	parsePage(t, svg)
}

// A form is judged as browsers send it: the dashboard's own form may arrive with another Host
// behind a proxy, and over plain http without Sec-Fetch-Site, and must pass; another site's must
// not.
func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		name, host, origin, fetchSite string
		want                          bool
	}{
		{"own form", "upkeep.example.net", "https://upkeep.example.net", "same-origin", true},
		{"own form from a browser that hides its origin", "upkeep.example.net", "null", "same-origin", true},
		{"own form behind a proxy that rewrites Host", "10.0.0.5:8484", "https://upkeep.example.net", "same-origin", true},
		{"own form over plain http", "upkeep.example.net:8484", "http://upkeep.example.net:8484", "", true},
		{"typed or bookmarked", "upkeep.example.net", "", "none", true},
		{"not a browser", "upkeep.example.net", "", "", true},
		{"older browser, same host", "upkeep.example.net", "https://upkeep.example.net", "", true},
		{"another site", "upkeep.example.net", "https://evil.example", "cross-site", false},
		{"a sibling subdomain", "upkeep.example.net", "https://other.example.net", "same-site", false},
		{"another site, older browser", "upkeep.example.net", "https://evil.example", "", false},
		{"opaque origin, older browser", "upkeep.example.net", "null", "", false},
	} {
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		req.Host = c.host
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		if c.fetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", c.fetchSite)
		}
		if got := sameOrigin(req); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
