package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/auth"
	"github.com/valicm/upkeep/internal/model"
	"github.com/valicm/upkeep/internal/report"
	"github.com/valicm/upkeep/internal/store"
	"github.com/valicm/upkeep/internal/web"
)

// handClock is a time the test moves on by hand.
type handClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *handClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *handClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// hub is a server with login = "users" and actions on, behind a real HTTP listener.
type hub struct {
	t         *testing.T
	st        *store.SQLite
	handClock *handClock
	srv       *httptest.Server
	public    ed25519.PublicKey
}

func newHub(t *testing.T) *hub {
	t.Helper()
	st, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "upkeep.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	privText, pubText := action.NewKey()
	priv, _ := action.ParsePrivateKey(privText)
	pub, _ := action.ParsePublicKey(pubText)
	c := &handClock{t: time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)}

	a := testAPI(st)
	a.now = c.now
	a.actions, a.accounts, a.actionKey = st, st, priv
	a.dashboard = web.Handler(web.Options{
		Store: st, Policy: model.DefaultPolicy(), Now: c.now, Version: "test",
		Login:   web.Login{Accounts: st, SecureCookies: false},
		Actions: web.Actions{Queue: st, Key: pubText},
	})
	h := &hub{t: t, st: st, handClock: c, srv: httptest.NewServer(a.handler()), public: pub}
	t.Cleanup(h.srv.Close)
	return h
}

// browser is one person's browser: it keeps cookies and does not follow redirects, so that
// the test sees where each answer leads.
func (h *hub) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (h *hub) get(c *http.Client, path string) (int, string, string) {
	h.t.Helper()
	res, err := c.Get(h.srv.URL + path)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Location"), string(body)
}

func (h *hub) post(c *http.Client, path string, form url.Values) (int, string, string) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", h.srv.URL)
	res, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Location"), string(body)
}

func (h *hub) code(secret string) string {
	h.t.Helper()
	c, err := auth.TOTPCode(secret, h.handClock.now())
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfOf(t *testing.T, page string) string {
	t.Helper()
	m := csrfField.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no form token on the page:\n%s", page)
	}
	return m[1]
}

// enrol makes a user through the command line's link and signs them in. It returns their
// browser and TOTP secret.
func (h *hub) enrol(name, password string) (*http.Client, string) {
	t := h.t
	t.Helper()
	ctx := context.Background()
	if err := h.st.AddUser(ctx, name, h.handClock.now()); err != nil {
		t.Fatal(err)
	}
	token, secret := auth.NewToken(), auth.NewTOTPSecret()
	h.st.SaveEnrolment(ctx, store.Enrolment{TokenHash: auth.HashToken(token), User: name, TOTPSecret: secret, Expires: h.handClock.now().Add(time.Hour)})

	b := h.browser()
	status, _, page := h.get(b, "/enrol/"+token)
	if status != http.StatusOK || !strings.Contains(page, secret) || !strings.Contains(page, "<svg") {
		t.Fatalf("enrolment page: %d\n%s", status, page)
	}
	// Two passwords that differ are refused, and so is a wrong code.
	if status, _, _ := h.post(b, "/enrol/"+token, url.Values{"password": {password}, "password2": {password + "x"}, "code": {h.code(secret)}}); status != http.StatusBadRequest {
		t.Errorf("different passwords: %d", status)
	}
	if status, _, _ := h.post(b, "/enrol/"+token, url.Values{"password": {password}, "password2": {password}, "code": {"000000"}}); status != http.StatusBadRequest {
		t.Errorf("a wrong code: %d", status)
	}
	status, _, page = h.post(b, "/enrol/"+token, url.Values{"password": {password}, "password2": {password}, "code": {h.code(secret)}})
	if status != http.StatusOK || strings.Count(page, "<li><code>") != auth.RecoveryCodes {
		t.Fatalf("enrolling: %d\n%s", status, page)
	}
	// The link works once.
	if status, _, _ := h.get(b, "/enrol/"+token); status != http.StatusNotFound {
		t.Errorf("a used link: %d", status)
	}
	// The code used to enrol cannot sign in: the next one is needed.
	h.handClock.add(30 * time.Second)
	status, loc, _ := h.post(b, "/login", url.Values{"user": {name}, "password": {password}, "code": {h.code(secret)}})
	if status != http.StatusSeeOther || loc != "./" {
		t.Fatalf("sign in: %d to %q", status, loc)
	}
	return b, secret
}

func TestLoginAndSessions(t *testing.T) {
	h := newHub(t)
	anon := h.browser()

	// Without a session every page leads to the sign-in; the sign-in and the files do not.
	if status, loc, _ := h.get(anon, "/updates"); status != http.StatusSeeOther || loc != "./login" {
		t.Errorf("a page without a session: %d to %q", status, loc)
	}
	if status, loc, _ := h.get(anon, "/systems/web1"); status != http.StatusSeeOther || loc != "../login" {
		t.Errorf("a deeper page: %d to %q", status, loc)
	}
	if status, _, _ := h.get(anon, "/login"); status != http.StatusOK {
		t.Errorf("the sign-in: %d", status)
	}
	if status, _, _ := h.get(anon, "/static/app.css"); status != http.StatusOK {
		t.Errorf("the stylesheet: %d", status)
	}
	// The API is the API's, with its tokens, not behind the login.
	if status, _, _ := h.get(anon, "/healthz"); status != http.StatusOK {
		t.Errorf("/healthz: %d", status)
	}

	b, secret := h.enrol("alice", "a long enough password")
	status, _, page := h.get(b, "/")
	if status != http.StatusOK || !strings.Contains(page, "alice") || !strings.Contains(page, "Sign out") {
		t.Fatalf("the overview, signed in: %d", status)
	}

	// A code is good once, even for a second browser with the right password.
	other := h.browser()
	used := h.code(secret)
	if status, _, _ := h.post(other, "/login", url.Values{"user": {"alice"}, "password": {"a long enough password"}, "code": {used}}); status != http.StatusUnauthorized {
		t.Errorf("a code used again: %d", status)
	}

	// Signing out needs the form's token.
	if status, _, _ := h.post(b, "/logout", url.Values{}); status != http.StatusForbidden {
		t.Errorf("sign-out without the token: %d", status)
	}
	if status, loc, _ := h.post(b, "/logout", url.Values{"csrf": {csrfOf(t, page)}}); status != http.StatusSeeOther || loc != "./login" {
		t.Errorf("sign-out: %d to %q", status, loc)
	}
	if status, _, _ := h.get(b, "/"); status != http.StatusSeeOther {
		t.Errorf("after signing out: %d", status)
	}

	// Five failures, and the sixth try waits, even with everything right.
	for range 5 {
		h.post(other, "/login", url.Values{"user": {"alice"}, "password": {"wrong password here"}, "code": {"123456"}})
	}
	h.handClock.add(30 * time.Second)
	status, _, page = h.post(other, "/login", url.Values{"user": {"alice"}, "password": {"a long enough password"}, "code": {h.code(secret)}})
	if status != http.StatusTooManyRequests || !strings.Contains(page, "Try again in 1 minute.") {
		t.Errorf("after five failures: %d", status)
	}
	// A minute later it works, with a fresh code.
	h.handClock.add(time.Minute)
	if status, _, _ := h.post(other, "/login", url.Values{"user": {"alice"}, "password": {"a long enough password"}, "code": {h.code(secret)}}); status != http.StatusSeeOther {
		t.Errorf("after the wait: %d", status)
	}

	// A session idle for longer than allowed has ended.
	h.handClock.add(13 * time.Hour)
	if status, _, _ := h.get(other, "/"); status != http.StatusSeeOther {
		t.Errorf("an idle session: %d", status)
	}

	// The activity log has it all.
	log, _ := h.st.AuditLog(context.Background(), 50)
	var events []string
	for _, e := range log {
		events = append(events, e.Event)
	}
	for _, want := range []string{"enrolled", "sign-in", "sign-in failed", "sign-out"} {
		if !strings.Contains(strings.Join(events, ","), want) {
			t.Errorf("the log lacks %q: %v", want, events)
		}
	}
}

func TestRecoveryCodeSignsInOnce(t *testing.T) {
	h := newHub(t)
	ctx := context.Background()
	h.st.AddUser(ctx, "bob", h.handClock.now())
	hash, _ := auth.HashPassword("another long password")
	token := auth.NewToken()
	h.st.SaveEnrolment(ctx, store.Enrolment{TokenHash: auth.HashToken(token), User: "bob", TOTPSecret: auth.NewTOTPSecret(), Expires: h.handClock.now().Add(time.Hour)})
	h.st.CompleteEnrolment(ctx, auth.HashToken(token), hash, 0, []string{auth.HashToken("abcde-fghjk")})

	b := h.browser()
	if status, _, _ := h.post(b, "/login", url.Values{"user": {"bob"}, "password": {"another long password"}, "code": {"ABCDE FGHJK"}}); status != http.StatusSeeOther {
		t.Fatalf("with a recovery code: %d", status)
	}
	if status, _, _ := h.post(h.browser(), "/login", url.Values{"user": {"bob"}, "password": {"another long password"}, "code": {"abcde-fghjk"}}); status != http.StatusUnauthorized {
		t.Errorf("the recovery code a second time: %d", status)
	}
}

// reportWithActions is a report of web1 that allows a restart and a reboot, trusting key.
func reportWithActions(key string) string {
	r := report.Report{Schema: 1, System: report.System{Name: "pi", Kind: "linux", Source: "agent"}, Sent: testNow,
		Actions: &report.Actions{Units: []string{"caddy.service"}, Reboot: true, Keys: []string{key}}}
	b, _ := json.Marshal(r)
	return string(b)
}

func (h *hub) agent(method, path, body string) (int, []byte) {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+piToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

func TestActionsEndToEnd(t *testing.T) {
	h := newHub(t)
	if status, body := h.agent(http.MethodPost, "/api/v1/report", reportWithActions(action.KeyString(h.public))); status != http.StatusOK {
		t.Fatalf("report: %d %s", status, body)
	}
	b, secret := h.enrol("alice", "a long enough password")

	status, _, page := h.get(b, "/systems/pi")
	if status != http.StatusOK || !strings.Contains(page, `id="actions"`) || !strings.Contains(page, "caddy.service") {
		t.Fatalf("the system page: %d\n%s", status, page)
	}
	if strings.Contains(page, "does not trust this hub") {
		t.Error("the page says the key is not trusted, and it is")
	}

	// The confirm page, then the request.
	status, _, page = h.get(b, "/systems/pi/actions/new?kind=restart-unit&target=caddy.service")
	if status != http.StatusOK || strings.Contains(page, `name="code"`) {
		t.Fatalf("confirm a restart: %d (a restart needs no code)", status)
	}
	csrf := csrfOf(t, page)
	// Something the machine does not allow is refused, whatever the form says.
	if status, _, _ := h.post(b, "/systems/pi/actions", url.Values{"csrf": {csrf}, "kind": {"restart-unit"}, "target": {"sshd.service"}}); status != http.StatusForbidden {
		t.Errorf("an action not allowed: %d", status)
	}
	if status, _, _ := h.post(b, "/systems/pi/actions", url.Values{"kind": {"restart-unit"}, "target": {"caddy.service"}}); status != http.StatusForbidden {
		t.Errorf("an action without the form's token: %d", status)
	}
	status, loc, _ := h.post(b, "/systems/pi/actions", url.Values{"csrf": {csrf}, "kind": {"restart-unit"}, "target": {"caddy.service"}})
	if status != http.StatusSeeOther || loc != "../../systems/pi#actions" {
		t.Fatalf("request: %d to %q", status, loc)
	}

	// The agent picks it up, signed by the hub's key.
	status, body := h.agent(http.MethodGet, "/api/v1/actions", "")
	if status != http.StatusOK {
		t.Fatalf("take: %d %s", status, body)
	}
	var got struct{ Action action.Signed }
	json.Unmarshal(body, &got)
	a, err := action.Verify([]ed25519.PublicKey{h.public}, got.Action)
	if err != nil || a.Kind != action.RestartUnit || a.Target != "caddy.service" || a.System != "pi" || a.RequestedBy != "alice" {
		t.Fatalf("the signed action: %+v, %v", a, err)
	}
	// Nothing more is waiting, and the shared token is told nothing at all.
	if status, _ := h.agent(http.MethodGet, "/api/v1/actions", ""); status != http.StatusNoContent {
		t.Errorf("a second take: %d", status)
	}
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/api/v1/actions", nil)
	req.Header.Set("Authorization", "Bearer "+sharedToken)
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != http.StatusForbidden {
		t.Errorf("the shared token: %d", res.StatusCode)
	}

	result := `{"status":"done","exit":0,"message":"caddy.service is active","output":"restarted"}`
	if status, body := h.agent(http.MethodPost, "/api/v1/actions/"+a.ID+"/result", result); status != http.StatusOK {
		t.Fatalf("result: %d %s", status, body)
	}
	if status, _ := h.agent(http.MethodPost, "/api/v1/actions/"+a.ID+"/result", result); status != http.StatusConflict {
		t.Errorf("a second result: %d", status)
	}
	if status, _, page = h.get(b, "/systems/pi"); !strings.Contains(page, "caddy.service is active") {
		t.Errorf("the result is not on the page: %d", status)
	}

	// A reboot needs a fresh code once the one from signing in is older than ten minutes.
	h.handClock.add(11 * time.Minute)
	status, _, page = h.get(b, "/systems/pi/actions/new?kind=reboot")
	if status != http.StatusOK || !strings.Contains(page, `name="code"`) {
		t.Fatalf("confirm a reboot: %d, asks for a code: %v", status, strings.Contains(page, `name="code"`))
	}
	csrf = csrfOf(t, page)
	if status, _, _ := h.post(b, "/systems/pi/actions", url.Values{"csrf": {csrf}, "kind": {"reboot"}, "code": {"000000"}}); status != http.StatusUnauthorized {
		t.Errorf("a reboot with a wrong code: %d", status)
	}
	if status, _, _ := h.post(b, "/systems/pi/actions", url.Values{"csrf": {csrf}, "kind": {"reboot"}, "code": {h.code(secret)}}); status != http.StatusSeeOther {
		t.Errorf("a reboot with the code: %d", status)
	}
	// And it can be taken back before the agent asks.
	recs, _ := h.st.RecentActions(context.Background(), "pi", 1)
	if len(recs) != 1 || recs[0].Kind != action.Reboot || recs[0].State != store.ActionPending {
		t.Fatalf("the queued reboot: %+v", recs)
	}
	if status, _, _ := h.post(b, "/systems/pi/actions/"+recs[0].ID+"/cancel", url.Values{"csrf": {csrf}}); status != http.StatusSeeOther {
		t.Errorf("cancel: %d", status)
	}
	if status, _ := h.agent(http.MethodGet, "/api/v1/actions", ""); status != http.StatusNoContent {
		t.Errorf("a cancelled action was handed out: %d", status)
	}

	// The activity page shows both.
	if status, _, page = h.get(b, "/activity"); status != http.StatusOK || !strings.Contains(page, "action requested") || !strings.Contains(page, "cancelled") {
		t.Errorf("activity: %d", status)
	}
}

func TestActionsOffWithoutUsers(t *testing.T) {
	path := writeConfig(t, `
listen = "127.0.0.1:0"
[actions]
key_file = "/nonexistent"
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), `login = \"users\"`) && !strings.Contains(err.Error(), `login = "users"`) {
		t.Errorf("actions without users: %v", err)
	}
}

// What deploy/vallic/start.sh writes, with a key: the server must take it as it is.
func TestVallicStartConfig(t *testing.T) {
	dir := t.TempDir()
	priv, _ := action.NewKey()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	token := write("token", sharedToken)
	key := write("action-key", priv)
	if err := os.Mkdir(filepath.Join(dir, "tokens"), 0o700); err != nil {
		t.Fatal(err)
	}
	system := write("tokens/vpn-waw", strings.Repeat("s", 32))
	path := write("server.toml", `# Written by deploy/vallic/start.sh on every start. Edit the files and variables it reads, not this one.
listen = "0.0.0.0:8080"
data_dir = "`+dir+`/data"
token_file = "`+token+`"

[tokens]
"vpn-waw" = "`+system+`"

[dashboard]
login = "users"
trusted_proxies = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"]

[actions]
key_file = "`+key+`"`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Dashboard.Login != loginUsers || len(cfg.trustedProxies) != 6 || cfg.actionKey == nil || !cfg.secureCookies() {
		t.Errorf("loaded %+v", cfg.Dashboard)
	}
	if len(cfg.systemTokens) != 1 {
		t.Errorf("system tokens: %d", len(cfg.systemTokens))
	}
}

func TestLoginFromAnotherSite(t *testing.T) {
	h := newHub(t)
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/login", strings.NewReader("user=alice&password=x&code=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("a sign-in posted from another site: %d", res.StatusCode)
	}
}

// Wrong sign-ins sent all at once are held to the same five as those sent one after the other.
func TestParallelSignIns(t *testing.T) {
	h := newHub(t)
	h.enrol("alice", "a long enough password")

	var checked, held atomic.Int32
	var all sync.WaitGroup
	for range 30 {
		all.Go(func() {
			h.handClock.add(time.Millisecond) // no two requests come at the same time
			status, _, _ := h.post(h.browser(), "/login", url.Values{"user": {"alice"}, "password": {"wrong password here"}, "code": {"123456"}})
			switch status {
			case http.StatusUnauthorized:
				checked.Add(1)
			case http.StatusTooManyRequests:
				held.Add(1)
			default:
				t.Errorf("a wrong sign-in: %d", status)
			}
		})
	}
	all.Wait()
	if checked.Load() != 5 || held.Load() != 25 {
		t.Errorf("%d passwords were checked and %d held back, want 5 and 25", checked.Load(), held.Load())
	}
}

// Whoever has somebody's session, and not their phone, gets five tries at a code. Then the
// session is over.
func TestWrongCodesEndTheSession(t *testing.T) {
	h := newHub(t)
	h.agent(http.MethodPost, "/api/v1/report", reportWithActions(action.KeyString(h.public)))
	b, secret := h.enrol("alice", "a long enough password")
	h.handClock.add(11 * time.Minute)
	_, _, page := h.get(b, "/systems/pi/actions/new?kind=reboot")
	csrf := csrfOf(t, page)
	reboot := func(code string) (int, string) {
		status, _, page := h.post(b, "/systems/pi/actions", url.Values{"csrf": {csrf}, "kind": {"reboot"}, "code": {code}})
		return status, page
	}

	// A right one in between forgets the wrong ones before it.
	for range 4 {
		if status, page := reboot("000000"); status != http.StatusUnauthorized || !strings.Contains(page, `name="code"`) {
			t.Fatalf("a wrong code: %d", status)
		}
	}
	if status, _ := reboot(h.code(secret)); status != http.StatusSeeOther {
		t.Fatalf("the right code after four wrong ones: %d", status)
	}

	h.handClock.add(11 * time.Minute)
	for range 4 {
		if status, page := reboot("000000"); status != http.StatusUnauthorized || !strings.Contains(page, `name="code"`) {
			t.Fatalf("a wrong code: %d", status)
		}
	}
	if status, page := reboot("000000"); status != http.StatusUnauthorized || !strings.Contains(page, "Signed out") {
		t.Errorf("the fifth wrong code: %d\n%s", status, page)
	}
	if status, loc, _ := h.get(b, "/systems/pi"); status != http.StatusSeeOther || loc != "../login" {
		t.Errorf("the session after five wrong codes: %d to %q", status, loc)
	}
	if status, _ := reboot(h.code(secret)); status == http.StatusSeeOther {
		t.Error("the right code still works after five wrong ones")
	}
}

// The same when the codes come all at once: of a burst only five are checked.
func TestParallelCodes(t *testing.T) {
	h := newHub(t)
	h.agent(http.MethodPost, "/api/v1/report", reportWithActions(action.KeyString(h.public)))
	b, _ := h.enrol("alice", "a long enough password")
	h.handClock.add(11 * time.Minute)
	_, _, page := h.get(b, "/systems/pi/actions/new?kind=reboot")
	csrf := csrfOf(t, page)

	var asked atomic.Int32 // answers that let somebody try again
	var all sync.WaitGroup
	for range 40 {
		all.Go(func() {
			h.handClock.add(time.Millisecond) // no two requests come at the same time
			if _, _, page := h.post(b, "/systems/pi/actions", url.Values{"csrf": {csrf}, "kind": {"reboot"}, "code": {"000000"}}); strings.Contains(page, `name="code"`) {
				asked.Add(1)
			}
		})
	}
	all.Wait()
	if n := asked.Load(); n != 4 {
		t.Errorf("%d wrong codes were answered with another try, want 4", n)
	}
	log, _ := h.st.AuditLog(context.Background(), 100)
	refused := 0
	for _, e := range log {
		if e.Event == "code refused" {
			refused++
		}
	}
	if refused != 5 {
		t.Errorf("%d codes were checked, want 5", refused)
	}
}
