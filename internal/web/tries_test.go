package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/auth"
	"github.com/valicm/upkeep/internal/model"
	"github.com/valicm/upkeep/internal/store"
)

const (
	alicesPassword = "a long enough password"
	// alicesHash is of that password, with parameters that make checking it cheap.
	alicesHash = "$argon2id$v=19$m=8,t=1,p=1$bm90IHNvIHJhbmRvbSBzYWx0$bxLMVL3+KQNAONFfR8dK5NVB9NO6YEWefoOk5zxqfU4"
)

// door is the dashboard of signedIn with a password and a TOTP secret for alice, at a time that
// the test moves on. Her session has to enter a code before a reboot.
type door struct {
	t      *testing.T
	st     *store.SQLite
	cookie *http.Cookie
	secret string
	now    time.Time
}

func newDoor(t *testing.T) *door {
	t.Helper()
	_, cookie, st := signedIn(t)
	d := &door{t: t, st: st, cookie: cookie, secret: auth.NewTOTPSecret(), now: loginNow}
	ctx := context.Background()
	if err := errors.Join(
		st.SaveEnrolment(ctx, store.Enrolment{TokenHash: "link", User: "alice", TOTPSecret: d.secret, Expires: d.now.Add(time.Hour)}),
		st.CompleteEnrolment(ctx, "link", alicesHash, 0, nil),
	); err != nil {
		t.Fatal(err)
	}
	return d
}

// handler is the dashboard over accounts: the store itself, or what a test puts in front of it.
func (d *door) handler(accounts store.Accounts) http.Handler {
	return Handler(Options{Store: d.st, Policy: model.DefaultPolicy(), Now: func() time.Time { return d.now }, Version: "test",
		Login:   Login{Accounts: accounts},
		Actions: Actions{Queue: d.st, Key: "ed25519:a key"}})
}

// code is the one alice's app shows now.
func (d *door) code() string {
	d.t.Helper()
	code, err := auth.TOTPCode(d.secret, d.now)
	if err != nil {
		d.t.Fatal(err)
	}
	return code
}

func postFrom(from, target string, fields url.Values) *http.Request {
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = net.JoinHostPort(from, "4000")
	return req
}

func signInFrom(from, user, password, code string) *http.Request {
	return postFrom(from, "/login", url.Values{"user": {user}, "password": {password}, "code": {code}})
}

// reboot asks for a reboot in alice's session.
func (d *door) reboot(code string) *http.Request {
	req := postFrom("192.0.2.7", "/systems/web1/actions", url.Values{"csrf": {"form-token"}, "kind": {"reboot"}, "code": {code}})
	req.AddCookie(d.cookie)
	return req
}

func answerTo(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// reboots is how many of them are queued.
func (d *door) reboots() int {
	d.t.Helper()
	recs, err := d.st.RecentActions(context.Background(), "web1", 100)
	if err != nil {
		d.t.Fatal(err)
	}
	return len(recs) - 1 // signedIn queues a restart
}

// logged is the details of every line of one kind in the activity log, the newest first.
func (d *door) logged(event string) []string {
	d.t.Helper()
	log, err := d.st.AuditLog(context.Background(), 100)
	if err != nil {
		d.t.Fatal(err)
	}
	var details []string
	for _, e := range log {
		if e.Event == event {
			details = append(details, e.Detail)
		}
	}
	return details
}

func TestSignInPause(t *testing.T) {
	for n, want := range map[int]time.Duration{
		1: 0, 4: 0, 5: time.Minute, 6: 2 * time.Minute, 7: 4 * time.Minute, 10: 32 * time.Minute,
		11: time.Hour, 12: time.Hour, 1000: time.Hour,
	} {
		if got := signInPause(n); got != want {
			t.Errorf("after %d wrong ones: %v, want %v", n, got, want)
		}
	}
}

// Somebody who knows alice's name tries passwords. That holds the name back, and it must not
// keep her out where she signed in before.
func TestNameHeldBack(t *testing.T) {
	d := newDoor(t)
	h := d.handler(d.st)
	const home, cafe, elsewhere = "192.0.2.7", "198.51.100.1", "203.0.113.9"
	const in, refused, held = http.StatusSeeOther, http.StatusUnauthorized, http.StatusTooManyRequests
	right := func(what, from string, want int) {
		t.Helper()
		if rec := answerTo(h, signInFrom(from, "alice", alicesPassword, d.code())); rec.Code != want {
			t.Errorf("%s: %d, want %d", what, rec.Code, want)
		}
	}
	wrong := func(what, from string, want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := answerTo(h, signInFrom(from, "alice", "not her password", "000000"))
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", what, rec.Code, want)
		}
		if page := rec.Body.String(); !strings.Contains(page, `value="alice"`) || strings.Contains(page, "Sign out") {
			t.Errorf("%s: the name is to be in the form, and not as somebody who is signed in:\n%s", what, page)
		}
		return rec
	}
	holdBack := func() {
		t.Helper()
		for range maxWrong {
			wrong("a wrong password from elsewhere", elsewhere, refused)
		}
	}

	right("at home, the first time", home, in)
	d.now = d.now.Add(time.Minute)
	holdBack()
	d.now = d.now.Add(30 * time.Second)
	if page := wrong("one more", elsewhere, held).Body.String(); !strings.Contains(page, "Try again in 1 minute.") {
		t.Errorf("the page does not say until when:\n%s", page)
	}
	right("from a new address", cafe, held)
	right("at home", home, in)
	// Signing in at home cleared what counts at home, and not the name.
	right("from the new address again", cafe, held)
	d.now = d.now.Add(30 * time.Second)
	right("from the new address, after the minute", cafe, in)
	// That cleared the name, and not the address the wrong ones came from.
	wrong("from elsewhere, the sixth", elsewhere, refused)
	if page := wrong("from elsewhere, within two minutes", elsewhere, held).Body.String(); !strings.Contains(page, "Try again in 2 minutes.") {
		t.Errorf("the page does not say until when:\n%s", page)
	}
	wrong("from yet another address", "203.0.113.10", refused)

	// At home there is a limit too, and it is a limit at home only.
	d.now = d.now.Add(time.Minute)
	for range maxWrong {
		wrong("a wrong password at home", home, refused)
	}
	right("at home, after five wrong ones", home, held)
	right("in the cafe, where she signed in as well", cafe, in)

	// A home counts as one for thirty days.
	d.now = d.now.Add(time.Minute)
	right("at home again", home, in)
	d.now = d.now.Add(29 * 24 * time.Hour)
	holdBack()
	right("at home after 29 days", home, in)
	wrong("from elsewhere, right after that", elsewhere, held)
	d.now = d.now.Add(31 * 24 * time.Hour)
	holdBack()
	right("at home after 31 days", home, held)
}

// The count of a name at an address must not be within reach of what somebody types as a name.
func TestNameLikeAKey(t *testing.T) {
	d := newDoor(t)
	h := d.handler(d.st)
	if rec := answerTo(h, signInFrom("192.0.2.7", "alice", alicesPassword, d.code())); rec.Code != http.StatusSeeOther {
		t.Fatalf("signing in: %d", rec.Code)
	}
	for range maxWrong {
		answerTo(h, signInFrom("203.0.113.9", "alice addr:192.0.2.7", "x", "000000"))
	}
	d.now = d.now.Add(30 * time.Second)
	if rec := answerTo(h, signInFrom("192.0.2.7", "alice", alicesPassword, d.code())); rec.Code != http.StatusSeeOther {
		t.Errorf("signing in after tries with a name that looks like a key: %d", rec.Code)
	}
}

// A network counts as one place: at home everybody has a new IPv6 address every day, and whoever
// guesses has as many as they like.
func TestNetwork(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.7": "192.0.2.7", "::ffff:192.0.2.7": "192.0.2.7",
		"2001:db8:1:2::7": "2001:db8:1:2::/64", "2001:db8:1:2:ffff:ffff:ffff:ffff": "2001:db8:1:2::/64", "2001:db8:1:3::7": "2001:db8:1:3::/64",
		"fe80::7%eth0": "fe80::/64", "@": "@",
	} {
		if got := network(addr); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}

	d := newDoor(t)
	h := d.handler(d.st)
	signIn := func(what, from string, want int) {
		t.Helper()
		if rec := answerTo(h, signInFrom(from, "alice", alicesPassword, d.code())); rec.Code != want {
			t.Errorf("%s: %d, want %d", what, rec.Code, want)
		}
	}
	signIn("at home, on monday", "2001:db8:1:1::7", http.StatusSeeOther)
	d.now = d.now.Add(24 * time.Hour)
	for i := range maxWrong {
		if rec := answerTo(h, signInFrom(fmt.Sprintf("2001:db8:2:2::%d", i), "alice", "x", "000000")); rec.Code != http.StatusUnauthorized {
			t.Errorf("a wrong password from elsewhere: %d", rec.Code)
		}
	}
	signIn("at home, on tuesday", "2001:db8:1:1::8", http.StatusSeeOther)
	if rec := answerTo(h, signInFrom("2001:db8:2:2::99", "bob", "x", "000000")); rec.Code != http.StatusTooManyRequests {
		t.Errorf("another name, from where the wrong ones came from: %d", rec.Code)
	}
}

// Somebody who is kept out gets a new link, and where they used it they can sign in.
func TestSignInAfterEnrolling(t *testing.T) {
	d := newDoor(t)
	h := d.handler(d.st)
	const here = "198.51.100.1"
	for range maxWrong {
		answerTo(h, signInFrom("203.0.113.9", "alice", "x", "000000"))
	}
	if rec := answerTo(h, signInFrom(here, "alice", alicesPassword, d.code())); rec.Code != http.StatusTooManyRequests {
		t.Errorf("while somebody guesses: %d", rec.Code)
	}
	if err := d.st.SaveEnrolment(t.Context(), store.Enrolment{TokenHash: auth.HashToken("link"), User: "alice", TOTPSecret: d.secret, Expires: d.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if rec := answerTo(h, postFrom(here, "/enrol/link", url.Values{"password": {alicesPassword}, "password2": {alicesPassword}, "code": {d.code()}})); rec.Code != http.StatusOK {
		t.Fatalf("the new link: %d\n%s", rec.Code, rec.Body)
	}
	d.now = d.now.Add(30 * time.Second)
	if rec := answerTo(h, signInFrom(here, "alice", alicesPassword, d.code())); rec.Code != http.StatusSeeOther {
		t.Errorf("after the new link: %d", rec.Code)
	}
}

// failing is a store that fails at one of these.
type failing struct {
	store.Accounts
	signedInFrom, try, user, recoveryCode error
}

func (f failing) SignedInFrom(ctx context.Context, since time.Time) (map[string][]string, error) {
	if f.signedInFrom != nil {
		return nil, f.signedInFrom
	}
	return f.Accounts.SignedInFrom(ctx, since)
}

func (f failing) Try(ctx context.Context, now time.Time, pause func(int) time.Duration, keys ...string) (int, time.Time, error) {
	if f.try != nil {
		return 0, time.Time{}, f.try
	}
	return f.Accounts.Try(ctx, now, pause, keys...)
}

func (f failing) User(ctx context.Context, name string) (store.User, error) {
	if f.user != nil {
		return store.User{}, f.user
	}
	return f.Accounts.User(ctx, name)
}

func (f failing) UseRecoveryCode(ctx context.Context, user, hash string, now time.Time) (bool, error) {
	if f.recoveryCode != nil {
		return false, f.recoveryCode
	}
	return f.Accounts.UseRecoveryCode(ctx, user, hash, now)
}

// serverLog is what the server logs until the test ends.
func serverLog(t *testing.T) *bytes.Buffer {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &log
}

// What cannot be counted is not checked, however right it is.
func TestTriesNotCounted(t *testing.T) {
	log := serverLog(t)
	d := newDoor(t)
	disk := errors.New("the disk is full")
	for _, c := range []struct {
		what  string
		store store.Accounts
		req   func() *http.Request
		want  string
	}{
		{"signing in, no count", failing{Accounts: d.st, try: disk},
			func() *http.Request { return signInFrom("192.0.2.7", "alice", alicesPassword, d.code()) }, "You could not be signed in. The server's log says why."},
		{"signing in, no activity log", failing{Accounts: d.st, signedInFrom: disk},
			func() *http.Request { return signInFrom("192.0.2.7", "alice", alicesPassword, d.code()) }, "You could not be signed in. The server's log says why."},
		{"a reboot, no count", failing{Accounts: d.st, try: disk},
			func() *http.Request { return d.reboot(d.code()) }, "The code could not be checked. The server's log says why."},
	} {
		log.Reset()
		d.now = d.now.Add(30 * time.Second) // for a code that was not used yet
		rec := answerTo(d.handler(c.store), c.req())
		if text := parsePage(t, rec.Body.String()).text; rec.Code != http.StatusInternalServerError || !strings.Contains(text, c.want) {
			t.Errorf("%s: %d\n%s", c.what, rec.Code, text)
		}
		if len(rec.Result().Cookies()) != 0 || d.reboots() != 0 {
			t.Errorf("%s: cookies %v, %d reboots", c.what, rec.Result().Cookies(), d.reboots())
		}
		if !strings.Contains(log.String(), "the disk is full") {
			t.Errorf("%s: the log says %q", c.what, log.String())
		}
		// The code was not looked at: with the store in order, it still works.
		if rec := answerTo(d.handler(d.st), c.req()); rec.Code != http.StatusSeeOther {
			t.Errorf("%s, and again with the store in order: %d", c.what, rec.Code)
		}
	}
}

// What is wrong is the same to whoever signs in. To whoever runs the server it is not.
func TestCheckFails(t *testing.T) {
	log := serverLog(t)
	d := newDoor(t)
	disk := errors.New("the disk is full")
	for _, c := range []struct {
		what  string
		store store.Accounts
		code  string
		want  string
	}{
		{"reading the user", failing{Accounts: d.st, user: disk}, d.code(), "the disk is full"},
		{"using a recovery code", failing{Accounts: d.st, recoveryCode: disk}, auth.NewRecoveryCodes()[0], "the disk is full"},
		{"a recovery code that does not exist", d.st, auth.NewRecoveryCodes()[0], ""},
	} {
		log.Reset()
		rec := answerTo(d.handler(c.store), signInFrom("192.0.2.7", "alice", alicesPassword, c.code))
		if rec.Code != http.StatusUnauthorized || !strings.Contains(log.String(), c.want) || (c.want == "") != (log.Len() == 0) {
			t.Errorf("%s: %d, and the log says %q", c.what, rec.Code, log.String())
		}
	}
	log.Reset()
	if answerTo(d.handler(d.st), signInFrom("192.0.2.7", "nobody", "x", "000000")); log.Len() != 0 {
		t.Errorf("a name that does not exist: the log says %q", log.String())
	}
}

// unread is a browser that does not take its answer until it is released.
type unread struct {
	*httptest.ResponseRecorder
	answered func()
	release  chan struct{}
}

func (u unread) Write(b []byte) (int, error) {
	u.answered()
	<-u.release
	return len(b), nil
}

// Only two passwords are checked at once. Nobody keeps others from their turn by not reading what
// they are answered.
func TestAnswersNotRead(t *testing.T) {
	d := newDoor(t)
	h := d.handler(d.st)
	release := make(chan struct{})
	var answered, done sync.WaitGroup
	for range maxWrong + 3 { // wrong ones, and some that are held back
		answered.Add(1)
		done.Go(func() {
			h.ServeHTTP(unread{httptest.NewRecorder(), sync.OnceFunc(answered.Done), release}, signInFrom("203.0.113.9", "bob", "x", "000000"))
		})
	}
	answered.Wait()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if rec := answerTo(h, signInFrom("192.0.2.7", "alice", alicesPassword, d.code()).WithContext(ctx)); rec.Code != http.StatusSeeOther {
		t.Errorf("a sign-in while others do not read their answers: %d", rec.Code)
	}
	close(release)
	done.Wait()
}

// Whoever guesses can take both turns. Where a user signed in before there is another one.
func TestTurnAtHome(t *testing.T) {
	d := newDoor(t)
	var hold atomic.Bool
	checking, release := make(chan struct{}), make(chan struct{})
	h := d.handler(between{Accounts: d.st, counted: func() {
		if hold.Load() {
			checking <- struct{}{}
			<-release
		}
	}})
	signIn := func(what, from string, want int) {
		t.Helper()
		d.now = d.now.Add(30 * time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if rec := answerTo(h, signInFrom(from, "alice", alicesPassword, d.code()).WithContext(ctx)); rec.Code != want {
			t.Errorf("%s: %d, want %d", what, rec.Code, want)
		}
	}
	signIn("at home", "192.0.2.7", http.StatusSeeOther)

	hold.Store(true)
	var done sync.WaitGroup
	for range 2 { // as many as there are turns
		done.Go(func() { answerTo(h, signInFrom("203.0.113.9", "bob", "x", "000000")) })
		<-checking
	}
	hold.Store(false)
	signIn("elsewhere, while others guess", "198.51.100.1", http.StatusServiceUnavailable)
	signIn("at home, while others guess", "192.0.2.7", http.StatusSeeOther)
	close(release)
	done.Wait()
}

// Whoever guesses makes the activity log long. It is not read again for every try.
func TestLogReadOnce(t *testing.T) {
	d := newDoor(t)
	read := 0
	h := d.handler(between{Accounts: d.st, asked: func() { read++ }})
	for i := range 10 {
		answerTo(h, signInFrom(fmt.Sprintf("203.0.113.%d", i), "bob", "x", "000000"))
	}
	if read != 1 {
		t.Errorf("it was read %d times", read)
	}
}

// The fifth wrong code signs out, and shows what anybody without a session is shown.
func TestFifthWrongCode(t *testing.T) {
	d := newDoor(t)
	h := d.handler(d.st)
	for range maxWrong - 1 {
		if rec := answerTo(h, d.reboot("000000")); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `name="code"`) {
			t.Fatalf("a wrong code: %d\n%s", rec.Code, rec.Body)
		}
	}
	rec := answerTo(h, d.reboot("000000"))
	stranger := answerTo(h, postFrom("192.0.2.7", "/systems/web1/actions", url.Values{"kind": {"reboot"}}))
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != stranger.Body.String() || !strings.Contains(rec.Body.String(), "Signed out") {
		t.Errorf("the fifth wrong code: %d\n%s\nwithout a session:\n%s", rec.Code, rec.Body, stranger.Body)
	}
	if c := rec.Result().Cookies(); len(c) != 1 || c[0].Name != sessionCookie || c[0].Value != "" || c[0].MaxAge >= 0 || c[0].Path != "/" {
		t.Errorf("the session's cookie is not taken back: %v", c)
	}
	if rec := getAs(h, d.cookie, "/"); rec.Code != http.StatusSeeOther {
		t.Errorf("the session after the fifth wrong code: %d", rec.Code)
	}
	if log := d.logged("code refused"); len(log) != maxWrong || log[0] != "web1: reboot (wrong 5 times, signed out)" || log[1] != "web1: reboot" {
		t.Errorf("the activity log: %q", log)
	}
}

// between is a store that lets something happen after a request has read its session, after its
// code or password was counted, or when the activity log is read.
type between struct {
	store.Accounts
	read, counted, asked func()
}

func (b between) SignedInFrom(ctx context.Context, since time.Time) (map[string][]string, error) {
	if b.asked != nil {
		b.asked()
	}
	return b.Accounts.SignedInFrom(ctx, since)
}

func (b between) Session(ctx context.Context, id string) (store.Session, error) {
	s, err := b.Accounts.Session(ctx, id)
	if b.read != nil {
		b.read()
	}
	return s, err
}

func (b between) Try(ctx context.Context, now time.Time, pause func(int) time.Duration, keys ...string) (int, time.Time, error) {
	n, until, err := b.Accounts.Try(ctx, now, pause, keys...)
	if b.counted != nil {
		b.counted()
	}
	return n, until, err
}

// A code that was on its way when the fifth wrong one ended the session is not checked any more,
// and the count it would need is still there.
func TestCodeOnItsWay(t *testing.T) {
	d := newDoor(t)
	h := d.handler(d.st)
	late := d.handler(between{Accounts: d.st, read: func() {
		for range maxWrong {
			answerTo(h, d.reboot("000000"))
		}
	}})
	for range 2 {
		rec := answerTo(late, d.reboot(d.code()))
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Signed out") || len(rec.Result().Cookies()) != 1 {
			t.Errorf("a right code that came too late: %d\n%s", rec.Code, rec.Body)
		}
		// Once more with the session back, as if deleting it had failed.
		d.st.CreateSession(context.Background(), store.Session{IDHash: auth.HashToken(d.cookie.Value), User: "alice", CSRF: "form-token", Created: d.now, LastSeen: d.now})
	}
	u, err := d.st.User(context.Background(), "alice")
	if err != nil || u.TOTPStep != 0 || d.reboots() != 0 {
		t.Errorf("the code was used: step %d, %d reboots, %v", u.TOTPStep, d.reboots(), err)
	}
	if log := d.logged("code refused"); len(log) != maxWrong {
		t.Errorf("the activity log: %q", log)
	}
}

// The browser sends a code twice when somebody double-clicks. The second finds it used, and that
// must not end the session, however many wrong ones there were before the right one.
func TestDoubleClick(t *testing.T) {
	for wrong := range maxWrong {
		d := newDoor(t)
		h := d.handler(d.st)
		for range wrong {
			answerTo(h, d.reboot("000000"))
		}
		// Neither goes on before both have read the session, which has no fresh code yet. And
		// after one is counted there is time for the other, if nothing keeps it out.
		var read, done sync.WaitGroup
		read.Add(2)
		h = d.handler(between{Accounts: d.st, read: func() { read.Done(); read.Wait() }, counted: func() { time.Sleep(20 * time.Millisecond) }})
		var answers [2]*httptest.ResponseRecorder
		for i := range answers {
			req := d.reboot(d.code())
			done.Go(func() { answers[i] = answerTo(h, req) })
		}
		done.Wait()

		first, second := answers[0], answers[1]
		if first.Code != http.StatusSeeOther {
			first, second = second, first
		}
		if first.Code != http.StatusSeeOther || second.Code != http.StatusUnauthorized || !strings.Contains(second.Body.String(), `name="code"`) {
			t.Errorf("after %d wrong codes: %d and %d\n%s", wrong, first.Code, second.Code, second.Body)
		}
		if rec := getAs(d.handler(d.st), d.cookie, "/"); rec.Code != http.StatusOK || d.reboots() != 1 {
			t.Errorf("after %d wrong codes and a double click: the session gives %d, %d reboots are queued", wrong, rec.Code, d.reboots())
		}
	}
}

// Closing the connection neither saves a session from its fifth wrong code nor loses what a right
// one asked for.
func TestConnectionClosed(t *testing.T) {
	for _, c := range []struct {
		what    string
		code    func(*door) string
		session int // what the overview answers afterwards
		reboots int
	}{
		{"a wrong code", func(*door) string { return "000000" }, http.StatusSeeOther, 0},
		{"the right code", (*door).code, http.StatusOK, 1},
	} {
		d := newDoor(t)
		h := d.handler(d.st)
		for range maxWrong - 1 {
			answerTo(h, d.reboot("000000"))
		}
		ctx, cancel := context.WithCancel(t.Context())
		answerTo(d.handler(between{Accounts: d.st, counted: cancel}), d.reboot(c.code(d)).WithContext(ctx))
		if rec := getAs(h, d.cookie, "/"); rec.Code != c.session || d.reboots() != c.reboots {
			t.Errorf("%s: the session gives %d, want %d; %d reboots, want %d", c.what, rec.Code, c.session, d.reboots(), c.reboots)
		}
	}

	// Nor does it make a wrong password of a right one.
	d := newDoor(t)
	ctx, cancel := context.WithCancel(t.Context())
	answerTo(d.handler(between{Accounts: d.st, counted: cancel}), signInFrom("192.0.2.7", "alice", alicesPassword, d.code()).WithContext(ctx))
	if in, failed := d.logged(store.EventSignIn), d.logged("sign-in failed"); len(in) != 2 || len(failed) != 0 { // signedIn logs one
		t.Errorf("a right sign-in: the activity log has %q and %q", in, failed)
	}
}
