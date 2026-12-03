package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/valicm/upkeep/internal/auth"
	"github.com/valicm/upkeep/internal/store"
)

const (
	sessionCookie = "upkeep_session"
	// maxFormBytes is far more than any form here sends.
	maxFormBytes = 64 << 10
	// maxWrong is how many wrong tries in a row are put up with. After them the next sign-in
	// waits a minute, and twice as long after every further one, up to maxWait. A session that
	// was asked for a code again ends.
	maxWrong = 5
	maxWait  = time.Hour
	// knownFor is how long a network counts as one that a user signs in from.
	knownFor = 30 * 24 * time.Hour
	// codeFresh is how long a TOTP code counts for a weighty action after it was entered.
	codeFresh = 10 * time.Minute
	// touchEvery keeps a session's last-seen time near enough without a write on every page.
	touchEvery = time.Minute
	// auditKept is how long the activity log keeps a line.
	auditKept = 365 * 24 * time.Hour
)

// Login is how people sign in to the dashboard. With Accounts set, every page but the sign-in,
// the enrolment and the static files needs a session.
type Login struct {
	Accounts       store.Accounts
	Issuer         string         // what authenticator apps call this account; "upkeep" unless set
	SecureCookies  bool           // the session cookie is only sent over HTTPS
	TrustedProxies []netip.Prefix // proxies whose X-Forwarded-For names the visitor
	SessionIdle    time.Duration  // 12 hours unless set
	SessionMax     time.Duration  // 7 days unless set
}

// viewer is who is signed in, for one request.
type viewer struct {
	Name     string
	CSRF     string
	session  string // the hash of the session's id
	codeAt   time.Time
	recently bool // a TOTP code was entered in this session within codeFresh
}

type viewerKey struct{}

func viewerOf(r *http.Request) *viewer {
	v, _ := r.Context().Value(viewerKey{}).(*viewer)
	return v
}

// requireLogin lets through what needs no session, and sends everyone else to sign in.
func (d *dashboard) requireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/login" || strings.HasPrefix(p, "/enrol/") || strings.HasPrefix(p, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		v := d.session(r)
		if v == nil {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				seeOther(w, rootFor(r)+"login")
				return
			}
			d.signedOut(w, r)
			return
		}
		if r.Method == http.MethodPost && !d.formFromHere(w, r, v) {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), viewerKey{}, v)))
	})
}

// signedOut answers a form that has no session, or whose session ended with it.
func (d *dashboard) signedOut(w http.ResponseWriter, r *http.Request) {
	// Nobody is signed in any more: the page must not offer the user's "Sign out".
	r = r.WithContext(context.WithValue(r.Context(), viewerKey{}, nil))
	d.message(w, r, http.StatusUnauthorized, "Signed out", "Your session has ended. Sign in again.")
}

// session finds the signed-in user of a request, or nil.
func (d *dashboard) session(r *http.Request) *viewer {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	accounts := d.opts.Login.Accounts
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	id := auth.HashToken(c.Value)
	s, err := accounts.Session(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			slog.Error("web: read a session", "err", err)
		}
		return nil
	}
	now := d.opts.Now()
	if s.LastSeen.Before(now.Add(-d.opts.Login.SessionIdle)) || s.Created.Before(now.Add(-d.opts.Login.SessionMax)) {
		accounts.DeleteSession(ctx, id)
		return nil
	}
	if now.Sub(s.LastSeen) > touchEvery {
		if err := accounts.TouchSession(ctx, id, now); err != nil {
			slog.Error("web: touch a session", "err", err)
		}
	}
	return &viewer{Name: s.User, CSRF: s.CSRF, session: id, codeAt: s.CodeAt,
		recently: !s.CodeAt.IsZero() && now.Sub(s.CodeAt) < codeFresh}
}

// formFromHere checks that a form was sent by this dashboard: the session's own token, and an
// Origin header, when the browser sends one, naming this host. It has answered when it says no.
func (d *dashboard) formFromHere(w http.ResponseWriter, r *http.Request, v *viewer) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		d.message(w, r, http.StatusBadRequest, "Not sent", "The form could not be read.")
		return false
	}
	if !sameOrigin(r) {
		d.message(w, r, http.StatusForbidden, "Not sent", "The form came from another site.")
		return false
	}
	if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(v.CSRF)) != 1 {
		d.message(w, r, http.StatusForbidden, "Not sent", "The form is out of date. Go back, reload the page and try again.")
		return false
	}
	return true
}

// crossOrigin is the standard library's check of where a form was posted from. It goes by
// Sec-Fetch-Site, which browsers send over https and to this machine, and compares Origin with
// Host when that header is missing, as it is over plain http on a LAN. Origin alone is not enough
// here: a proxy in front may pass on a Host other than the one in the address bar.
var crossOrigin = http.NewCrossOriginProtection()

// sameOrigin reports whether a form was posted from this dashboard, as far as the browser says:
// a request with neither header (not from a browser) passes, as the session's token is then
// what counts.
func sameOrigin(r *http.Request) bool {
	return crossOrigin.Check(r) == nil
}

// clientAddress is the visitor's address: the connection's, or, from a trusted proxy, the
// last address in X-Forwarded-For that is not one of the proxies.
func (d *dashboard) clientAddress(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !d.trusted(addr) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if !d.trusted(a) {
			return a.String()
		}
	}
	return host
}

func (d *dashboard) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range d.opts.Login.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (d *dashboard) audit(r *http.Request, user, event, detail string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), storeTimeout)
	defer cancel()
	e := store.AuditEntry{At: d.opts.Now(), User: user, Address: d.clientAddress(r), Event: event, Detail: detail}
	if err := d.opts.Login.Accounts.Audit(ctx, e); err != nil {
		slog.Error("web: write the activity log", "event", event, "err", err)
	}
	if event == store.EventSignIn || event == store.EventEnrolled {
		d.homesLock.Lock()
		d.homesRead = time.Time{}
		d.homesLock.Unlock()
	}
}

type loginPage struct {
	page
	Name  string // what was typed in; User is who is signed in
	Error string
}

func (d *dashboard) loginForm(w http.ResponseWriter, r *http.Request) {
	if d.session(r) != nil {
		seeOther(w, rootFor(r))
		return
	}
	p := d.page(r, d.opts.Now(), "", "Sign in")
	p.Live = false
	d.render(w, r, http.StatusOK, "login", loginPage{page: p})
}

// signInPause is how long sign-ins wait after the nth wrong one in a row.
func signInPause(n int) time.Duration {
	if n < maxWrong {
		return 0
	}
	return min(time.Minute<<min(n-maxWrong, 6), maxWait)
}

func (d *dashboard) login(w http.ResponseWriter, r *http.Request) {
	// No session yet, so no form token: another site must not sign a visitor in to an
	// account of its choosing.
	if !sameOrigin(r) {
		d.message(w, r, http.StatusForbidden, "Not sent", "The form came from another site.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		d.message(w, r, http.StatusBadRequest, "Not sent", "The form could not be read.")
		return
	}
	name := strings.TrimSpace(r.PostFormValue("user"))
	password := r.PostFormValue("password")
	code := r.PostFormValue("code")
	now := d.opts.Now()
	addr := d.clientAddress(r)
	accounts := d.opts.Login.Accounts

	p := d.page(r, now, "", "Sign in")
	p.Live = false
	again := func(status int, why string) {
		d.render(w, r, status, "login", loginPage{page: p, Name: name, Error: why})
	}
	if len(name) > 100 {
		name = name[:100]
	}
	how, status, why := d.tryLogin(r.Context(), addr, name, password, code, now)
	if status != http.StatusOK {
		if status == http.StatusUnauthorized {
			d.audit(r, name, "sign-in failed", "")
		}
		again(status, why)
		return
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), storeTimeout)
	defer cancel()
	token := auth.NewToken()
	s := store.Session{IDHash: auth.HashToken(token), User: name, CSRF: auth.NewToken(),
		Created: now, LastSeen: now, CodeAt: now, Address: addr}
	if err := accounts.CreateSession(ctx, s); err != nil {
		slog.Error("web: create a session", "err", err)
		again(http.StatusInternalServerError, "You could not be signed in. The server's log says why.")
		return
	}
	accounts.DeleteSessions(ctx, now.Add(-d.opts.Login.SessionIdle), now.Add(-d.opts.Login.SessionMax))
	accounts.PruneTries(ctx, now)
	accounts.PruneAudit(ctx, now.Add(-auditKept))
	d.audit(r, name, store.EventSignIn, how)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", MaxAge: int(d.opts.Login.SessionMax.Seconds()),
		HttpOnly: true, Secure: d.opts.Login.SecureCookies, SameSite: http.SameSiteStrictMode,
	})
	seeOther(w, rootFor(r))
}

// network is what counts as one place: an IPv4 address, or the /64 of an IPv6 address. Whoever has
// one address there has them all, and many devices take a new one every day.
func network(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// atHome reports whether user signed in from that network before. The activity log says so, and is
// read again after every right sign-in. Not for every try: somebody who guesses makes it long.
func (d *dashboard) atHome(ctx context.Context, user, from string, now time.Time) (bool, error) {
	d.homesLock.Lock()
	defer d.homesLock.Unlock()
	if now.Sub(d.homesRead) > time.Hour {
		homes, err := d.opts.Login.Accounts.SignedInFrom(ctx, now.Add(-knownFor))
		if err != nil {
			return false, err
		}
		d.homes, d.homesRead = homes, now
	}
	return slices.ContainsFunc(d.homes[user], func(addr string) bool { return network(addr) == from }), nil
}

// tryLogin waits for its turn, counts the try and checks it. It says how the code was given, or
// with which status and words to refuse. It answers nobody itself: whoever reads slowly would
// keep others from their turn.
func (d *dashboard) tryLogin(ctx context.Context, addr, name, password, code string, now time.Time) (how string, status int, why string) {
	wait, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()

	// A try counts for its network and for its name. Where the user signed in before, the name
	// has a count of its own, so that nobody elsewhere can keep them out. The network comes
	// first in that key: no name typed in can be made to equal another one.
	accounts := d.opts.Login.Accounts
	from := network(addr)
	addrKey, userKey := "addr:"+from, "user:"+strings.ToLower(name)
	home, err := d.atHome(wait, name, from, now)
	turns := d.hashing
	if home {
		userKey = addrKey + " " + userKey
		turns = d.hashingAtHome
	}

	// Only so many password checks at once: each takes 64 MiB for a moment. Whoever is at home
	// does not wait behind those who guess.
	select {
	case turns <- struct{}{}:
		defer func() { <-turns }()
	case <-wait.Done():
		return "", http.StatusServiceUnavailable, "The server is busy. Try again."
	}
	// However long the turn took to come, and also when the browser goes away: a right password
	// must not be counted as a wrong one.
	ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()

	var until time.Time
	if err == nil {
		_, until, err = accounts.Try(ctx, now, signInPause, addrKey, userKey)
	}
	if err != nil {
		// What is not counted has no limit, so nobody signs in.
		slog.Error("web: count a sign-in", "err", err)
		return "", http.StatusInternalServerError, "You could not be signed in. The server's log says why."
	}
	if !until.IsZero() {
		// Not a time of day: it would be the server's, and the reader may be elsewhere.
		minutes := int((until.Sub(now) + time.Minute - 1) / time.Minute)
		return "", http.StatusTooManyRequests, "Too many failed attempts. Try again in " + count(minutes, "minute", "minutes") + "."
	}

	how, ok := d.checkLogin(ctx, name, password, code, now)
	if !ok {
		// The same words whatever was wrong: nobody learns which names exist.
		return "", http.StatusUnauthorized, "The user, the password or the code is wrong."
	}
	if err := accounts.ClearTries(ctx, addrKey, userKey); err != nil {
		slog.Error("web: forget failed sign-ins", "err", err)
	}
	return how, http.StatusOK, ""
}

// checkLogin checks a name, a password and a code, and says how the code was given.
func (d *dashboard) checkLogin(ctx context.Context, name, password, code string, now time.Time) (string, bool) {
	accounts := d.opts.Login.Accounts
	u, err := accounts.User(ctx, name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		slog.Error("web: read a user", "err", err)
	}
	if err != nil || !u.Enrolled() {
		auth.WasteTime(password)
		return "", false
	}
	if !auth.VerifyPassword(u.PasswordHash, password) {
		return "", false
	}
	if auth.LooksLikeRecoveryCode(code) {
		used, err := accounts.UseRecoveryCode(ctx, name, auth.HashToken(auth.NormalizeRecoveryCode(code)), now)
		if err != nil {
			slog.Error("web: use a recovery code", "err", err)
		}
		if err != nil || !used {
			return "", false
		}
		left, _ := accounts.RecoveryCodesLeft(ctx, name)
		return fmt.Sprintf("with a recovery code, %d left", left), true
	}
	return "", d.acceptCode(ctx, u, code, now)
}

// acceptCode checks a TOTP code of u and uses it up.
func (d *dashboard) acceptCode(ctx context.Context, u store.User, code string, now time.Time) bool {
	step, ok := auth.VerifyTOTP(u.TOTPSecret, code, now, u.TOTPStep)
	if !ok {
		return false
	}
	accepted, err := d.opts.Login.Accounts.AcceptTOTPStep(ctx, u.Name, step)
	if err != nil {
		slog.Error("web: store a TOTP step", "err", err)
	}
	return accepted
}

// codeAgain counts and checks the code that v is asked for again before a weighty action. n is how
// many there were since the last right one; past maxWrong none is checked any more.
func (d *dashboard) codeAgain(ctx context.Context, v *viewer, code string, now time.Time) (n int, ok bool, err error) {
	// One at a time. The second of a double click finds its code used already: it must not count
	// on top of the wrong ones that the first is about to clear.
	d.codes.Lock()
	defer d.codes.Unlock()
	accounts := d.opts.Login.Accounts
	u, err := accounts.User(ctx, v.Name)
	if err != nil {
		return 0, false, err
	}
	key := "code:" + v.session
	n, _, err = accounts.Try(ctx, now, func(int) time.Duration { return 0 }, key)
	if err != nil || n > maxWrong || !d.acceptCode(ctx, u, code, now) {
		return n, false, err
	}
	if err := accounts.ClearTries(ctx, key); err != nil {
		slog.Error("web: forget wrong codes", "err", err)
	}
	if err := accounts.SetSessionCode(ctx, v.session, now); err != nil {
		slog.Error("web: store when a code was entered", "err", err)
	}
	return n, true, nil
}

func (d *dashboard) logout(w http.ResponseWriter, r *http.Request) {
	if v := viewerOf(r); v != nil {
		d.endSession(w, r, v)
		d.audit(r, v.Name, "sign-out", "")
	}
	seeOther(w, rootFor(r)+"login")
}

// endSession forgets the session of v, in the store and in the browser.
func (d *dashboard) endSession(w http.ResponseWriter, r *http.Request, v *viewer) {
	// Closing the connection must not save a session that has to end.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), storeTimeout)
	defer cancel()
	if err := d.opts.Login.Accounts.DeleteSession(ctx, v.session); err != nil {
		slog.Error("web: end a session", "err", err)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: d.opts.Login.SecureCookies, SameSite: http.SameSiteStrictMode})
}

type enrolPage struct {
	page
	Name   string // whose link it is; User is who is signed in
	Secret string
	URI    template.URL
	QR     template.HTML
	Error  string
	Codes  []string // after enrolling: the recovery codes, shown once
}

// enrolment finds the link a request names, or answers that it is no good.
func (d *dashboard) enrolment(w http.ResponseWriter, r *http.Request) (store.Enrolment, bool) {
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	e, err := d.opts.Login.Accounts.Enrolment(ctx, auth.HashToken(r.PathValue("token")))
	if err == nil && e.Expires.After(d.opts.Now()) {
		return e, true
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		slog.Error("web: read an enrolment", "err", err)
	}
	d.message(w, r, http.StatusNotFound, "Link not valid",
		"This link was used already, has expired or was replaced by a newer one. Ask for a new one: upkeep server user reset <name>.")
	return store.Enrolment{}, false
}

func (d *dashboard) enrolPageFor(r *http.Request, e store.Enrolment) enrolPage {
	p := d.page(r, d.opts.Now(), "", "Set up your sign-in")
	p.Live = false
	uri := auth.TOTPURI(d.opts.Login.Issuer, e.User, e.TOTPSecret)
	return enrolPage{page: p, Name: e.User, Secret: e.TOTPSecret, URI: template.URL(uri), QR: qrSVG(uri)}
}

func (d *dashboard) enrolForm(w http.ResponseWriter, r *http.Request) {
	if e, ok := d.enrolment(w, r); ok {
		d.render(w, r, http.StatusOK, "enrol", d.enrolPageFor(r, e))
	}
}

func (d *dashboard) enrol(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		d.message(w, r, http.StatusForbidden, "Not sent", "The form came from another site.")
		return
	}
	e, ok := d.enrolment(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		d.message(w, r, http.StatusBadRequest, "Not sent", "The form could not be read.")
		return
	}
	pg := d.enrolPageFor(r, e)
	again := func(why string) {
		pg.Error = why
		d.render(w, r, http.StatusBadRequest, "enrol", pg)
	}
	password := r.PostFormValue("password")
	if password != r.PostFormValue("password2") {
		again("The two passwords are not the same.")
		return
	}
	if err := auth.CheckPassword(password); err != nil {
		again(capitalize(err.Error()) + ".")
		return
	}
	step, ok := auth.VerifyTOTP(e.TOTPSecret, r.PostFormValue("code"), d.opts.Now(), 0)
	if !ok {
		again("The code is not right. Check that the app has the secret above and that the phone's clock is right.")
		return
	}
	select {
	case d.hashing <- struct{}{}:
		defer func() { <-d.hashing }()
	case <-r.Context().Done():
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		again(capitalize(err.Error()) + ".")
		return
	}
	codes := auth.NewRecoveryCodes()
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashToken(c)
	}
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	if err := d.opts.Login.Accounts.CompleteEnrolment(ctx, e.TokenHash, hash, step, hashes); err != nil {
		if errors.Is(err, store.ErrState) {
			d.message(w, r, http.StatusConflict, "Link not valid", "This link was used in the meantime.")
			return
		}
		slog.Error("web: complete an enrolment", "err", err)
		again("The sign-in could not be stored. The server's log says why.")
		return
	}
	d.audit(r, e.User, store.EventEnrolled, "")
	done := d.page(r, d.opts.Now(), "", "Your sign-in is ready")
	done.Live = false
	d.render(w, r, http.StatusOK, "enrolled", enrolPage{page: done, Name: e.User, Codes: codes})
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// qrSVG draws the QR code of text as inline SVG: markup, not an image from somewhere, which the
// page's Content-Security-Policy allows as it is.
func qrSVG(text string) template.HTML {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return ""
	}
	const quiet = 4 // the white border scanners need, in modules
	size := code.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" class="qr" viewBox="0 0 %d %d" role="img" aria-label="QR code of the TOTP secret" shape-rendering="crispEdges">`, size, size)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/><path fill="#000000" d="`, size, size)
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	// Built here from numbers alone; nothing of the text is in the markup.
	return template.HTML(b.String())
}

// seeOther sends the browser on to a relative address. http.Redirect would make it absolute,
// and the dashboard may be served under a prefix that a proxy strips.
func seeOther(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}
