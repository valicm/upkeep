package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/action"
)

func openTest(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "upkeep.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestUsersAndEnrolment(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

	if err := s.AddUser(ctx, "alice", now); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUser(ctx, "alice", now); !errors.Is(err, ErrExists) {
		t.Fatalf("second add: %v", err)
	}
	u, err := s.User(ctx, "alice")
	if err != nil || u.Enrolled() {
		t.Fatalf("new user %+v, %v", u, err)
	}

	if err := s.SaveEnrolment(ctx, Enrolment{TokenHash: "old", User: "alice", TOTPSecret: "S1", Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// A new link replaces the old one.
	if err := s.SaveEnrolment(ctx, Enrolment{TokenHash: "new", User: "alice", TOTPSecret: "S2", Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enrolment(ctx, "old"); !errors.Is(err, ErrNotFound) {
		t.Errorf("old link: %v", err)
	}
	e, err := s.Enrolment(ctx, "new")
	if err != nil || e.TOTPSecret != "S2" || !e.Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("enrolment %+v, %v", e, err)
	}
	if err := s.CompleteEnrolment(ctx, "new", "HASH", 42, []string{"r1", "r2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteEnrolment(ctx, "new", "HASH", 42, nil); !errors.Is(err, ErrState) {
		t.Errorf("a link used twice: %v", err)
	}
	u, _ = s.User(ctx, "alice")
	if !u.Enrolled() || u.TOTPSecret != "S2" || u.TOTPStep != 42 {
		t.Errorf("enrolled user %+v", u)
	}

	// A TOTP step is accepted once, and never an older one.
	if ok, _ := s.AcceptTOTPStep(ctx, "alice", 42); ok {
		t.Error("the enrolment's own step was accepted again")
	}
	if ok, _ := s.AcceptTOTPStep(ctx, "alice", 43); !ok {
		t.Error("a newer step was refused")
	}
	if ok, _ := s.AcceptTOTPStep(ctx, "alice", 43); ok {
		t.Error("a step was accepted twice")
	}

	// A recovery code works once.
	if ok, _ := s.UseRecoveryCode(ctx, "alice", "r1", now); !ok {
		t.Error("a recovery code was refused")
	}
	if ok, _ := s.UseRecoveryCode(ctx, "alice", "r1", now); ok {
		t.Error("a recovery code worked twice")
	}
	if n, _ := s.RecoveryCodesLeft(ctx, "alice"); n != 1 {
		t.Errorf("%d codes left", n)
	}

	// Reset takes everything away, sessions included.
	s.CreateSession(ctx, Session{IDHash: "sess", User: "alice", CSRF: "c", Created: now, LastSeen: now})
	if err := s.ResetUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.User(ctx, "alice"); u.Enrolled() {
		t.Error("still enrolled after reset")
	}
	if _, err := s.Session(ctx, "sess"); !errors.Is(err, ErrNotFound) {
		t.Errorf("session after reset: %v", err)
	}
	if err := s.RemoveUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.User(ctx, "alice"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed user: %v", err)
	}
	if err := s.ResetUser(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("reset of nobody: %v", err)
	}
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Date(2026, 11, 30, 10, 0, 0, 500, time.UTC)
	s.AddUser(ctx, "bob", now)

	if err := s.CreateSession(ctx, Session{IDHash: "a", User: "bob", CSRF: "x", Created: now, LastSeen: now, Address: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	s.CreateSession(ctx, Session{IDHash: "b", User: "bob", CSRF: "y", Created: now.Add(-8 * 24 * time.Hour), LastSeen: now})
	s.SetSessionCode(ctx, "a", now)
	got, err := s.Session(ctx, "a")
	if err != nil || got.CSRF != "x" || !got.CodeAt.Equal(now) || got.Address != "192.0.2.1" {
		t.Fatalf("session %+v, %v", got, err)
	}
	// Idle for 12 hours, or older than 7 days, ends.
	s.TouchSession(ctx, "a", now.Add(time.Hour))
	if err := s.DeleteSessions(ctx, now.Add(-12*time.Hour), now.Add(-7*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, "a"); err != nil {
		t.Errorf("a fresh session went: %v", err)
	}
	if _, err := s.Session(ctx, "b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an old session stayed: %v", err)
	}

	s.Audit(ctx, AuditEntry{At: now, User: "bob", Event: "sign-in"})
	s.Audit(ctx, AuditEntry{At: now.Add(time.Second), User: "bob", Event: "sign-out"})
	log, err := s.AuditLog(ctx, 10)
	if err != nil || len(log) != 2 || log[0].Event != "sign-out" {
		t.Errorf("audit %+v, %v", log, err)
	}
}

func noPause(int) time.Duration { return 0 }

// minutesAfterThree lets three tries pass. After the third a key waits three minutes, after the
// fourth four, and so on.
func minutesAfterThree(n int) time.Duration {
	if n < 3 {
		return 0
	}
	return time.Duration(n) * time.Minute
}

func TestTries(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	began := time.Date(2026, 11, 30, 10, 0, 0, 500, time.UTC)
	const second, minute, day = time.Second, time.Minute, 24 * time.Hour
	a, b, both := []string{"a"}, []string{"b"}, []string{"a", "b"}

	for _, c := range []struct {
		what  string
		at    time.Duration // since began
		keys  []string
		n     int           // how many there are now, or
		until time.Duration // when the wait ends
	}{
		{what: "the first", at: 0, keys: a, n: 1},
		{what: "the second", at: 1 * second, keys: a, n: 2},
		{what: "the third", at: 2 * second, keys: a, n: 3},
		{what: "the fourth, too soon", at: 3 * second, keys: a, until: 3*minute + 2*second},
		{what: "another key", at: 3 * second, keys: b, n: 1},
		{what: "both, and one has to wait", at: 4 * second, keys: both, until: 3*minute + 2*second},
		{what: "the other, which was not counted with it", at: 5 * second, keys: b, n: 2},
		{what: "a moment before the wait ends", at: 3*minute + 2*second - 1, keys: a, until: 3*minute + 2*second},
		{what: "the wait is over, and those before did not make it longer", at: 3*minute + 2*second, keys: a, n: 4},
		{what: "a longer wait", at: 4 * minute, keys: a, until: 7*minute + 2*second},
		{what: "both again: the higher count", at: 8 * minute, keys: both, n: 5},
		{what: "the longer of two waits", at: 9 * minute, keys: both, until: 13 * minute},
		{what: "the shorter one ends first", at: 11 * minute, keys: b, n: 4},
		{what: "almost a day after the last", at: 8*minute + day - second, keys: a, n: 6},
		{what: "more than a day after the last", at: 8*minute + 2*day, keys: both, n: 1},
	} {
		n, until, err := s.Try(ctx, began.Add(c.at), minutesAfterThree, c.keys...)
		switch {
		case err != nil:
			t.Fatalf("%s: %v", c.what, err)
		case c.until != 0 && !until.Equal(began.Add(c.until)):
			t.Errorf("%s: until %v, want %v", c.what, until, began.Add(c.until))
		case c.until == 0 && (n != c.n || !until.IsZero()):
			t.Errorf("%s: %d tries, until %v, want %d", c.what, n, until, c.n)
		}
	}

	// Clearing forgets the keys it names.
	later := began.Add(3 * day)
	s.Try(ctx, later, noPause, "a", "b", "c")
	if err := s.ClearTries(ctx, "a", "b"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key  string
		want int
	}{{"a", 1}, {"b", 1}, {"c", 2}} {
		if n, _, err := s.Try(ctx, later, noPause, c.key); err != nil || n != c.want {
			t.Errorf("%s after clearing a and b: %d, %v, want %d", c.key, n, err, c.want)
		}
	}

	// However many other keys there are, a try does not go through them. Pruning does.
	stored := func(what string, want int) {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM login_failures`).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d keys, %v, want %d", what, n, err, want)
		}
	}
	later = later.Add(day + second)
	s.Try(ctx, later, noPause, "a")
	stored("a try a day later", 3)
	if err := s.PruneTries(ctx, later); err != nil {
		t.Error(err)
	}
	stored("pruned", 1)

	// Of two requests the later one may be counted first. The earlier one counts all the same.
	s.Try(ctx, later.Add(time.Millisecond), noPause, "d")
	if n, until, err := s.Try(ctx, later, noPause, "d"); err != nil || n != 2 || !until.IsZero() {
		t.Errorf("a try that was overtaken: %d, until %v, %v", n, until, err)
	}
}

// However many tries come at once, each is counted after the one before it, and none fails
// because another one writes to the database in between.
func TestTriesAtOnce(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	const tries = 60

	one, two := [][]string{{"a"}}, [][]string{{"a", "b"}, {"b", "a"}}
	for _, c := range []struct {
		what  string
		keys  [][]string // taken in turn
		pause func(int) time.Duration
		want  int // how many are counted
	}{
		{"one key", one, noPause, tries},
		{"one key that has to wait", one, minutesAfterThree, 3},
		{"two keys", two, noPause, tries},
		{"two keys that have to wait", two, minutesAfterThree, 3},
	} {
		t.Run(c.what, func(t *testing.T) {
			s := openTest(t)
			var all sync.WaitGroup
			var mu sync.Mutex
			var counted []int
			for i := range tries {
				all.Go(func() {
					// Each with a time of its own, as requests have, and not in their order.
					n, until, err := s.Try(ctx, now.Add(-time.Duration(i)*time.Millisecond), c.pause, c.keys[i%len(c.keys)]...)
					if err != nil {
						t.Error(err)
						return
					}
					if until.IsZero() {
						mu.Lock()
						counted = append(counted, n)
						mu.Unlock()
					}
				})
			}
			all.Wait()

			slices.Sort(counted)
			for i, n := range counted {
				if n != i+1 {
					t.Fatalf("counted %v", counted)
				}
			}
			if len(counted) != c.want {
				t.Errorf("%d tries were counted, want %d", len(counted), c.want)
			}
			for _, key := range c.keys[0] {
				if n, _, _ := s.Try(ctx, now, noPause, key); n != c.want+1 {
					t.Errorf("the next try of %s is number %d, want %d", key, n, c.want+1)
				}
			}
		})
	}
}

// Links that are used at the same moment all work: one has to wait for the other, not to fail.
func TestCompleteEnrolmentAtOnce(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	var names []string
	for i := range 50 {
		name := fmt.Sprint("alice", i)
		names = append(names, name)
		if err := s.AddUser(ctx, name, now); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveEnrolment(ctx, Enrolment{TokenHash: name, User: name, TOTPSecret: "SECRET", Expires: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	var all sync.WaitGroup
	for _, name := range names {
		all.Go(func() {
			if err := s.CompleteEnrolment(ctx, name, "hash", 1, []string{"a", "b"}); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
	all.Wait()
}

func TestSignedInFrom(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	for _, e := range []AuditEntry{
		{At: at, User: "alice", Address: "192.0.2.7", Event: EventSignIn, Detail: "with a recovery code, 9 left"},
		{At: at, User: "alice", Address: "192.0.2.8", Event: "sign-in failed"},
		{At: at.Add(1), User: "alice", Address: "192.0.2.7", Event: EventSignIn},
		{At: at.Add(1), User: "alice", Address: "2001:db8::7", Event: EventEnrolled},
		{At: at, User: "bob", Address: "192.0.2.9", Event: EventSignIn},
	} {
		if err := s.Audit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		since      time.Time
		alice, bob []string
	}{
		{at.Add(-time.Hour), []string{"192.0.2.7", "2001:db8::7"}, []string{"192.0.2.9"}},
		{at, []string{"192.0.2.7", "2001:db8::7"}, []string{"192.0.2.9"}},
		{at.Add(1), []string{"192.0.2.7", "2001:db8::7"}, nil},
		{at.Add(2), nil, nil},
	} {
		got, err := s.SignedInFrom(ctx, c.since)
		slices.Sort(got["alice"])
		if err != nil || !slices.Equal(got["alice"], c.alice) || !slices.Equal(got["bob"], c.bob) {
			t.Errorf("since %v: %v, %v, want %v and %v", c.since, got, err, c.alice, c.bob)
		}
	}
}

func TestActionQueue(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	add := func(id string, at time.Time) {
		t.Helper()
		if err := s.AddAction(ctx, action.Action{ID: id, System: "web1", Kind: action.RestartUnit, Target: "caddy.service",
			RequestedBy: "alice", Issued: at, Expires: at.Add(action.Lifetime)}); err != nil {
			t.Fatal(err)
		}
	}
	add("first", now)
	add("second", now.Add(time.Second))

	if _, found, _ := s.TakeAction(ctx, "other", now); found {
		t.Error("another system was handed web1's action")
	}
	r, found, err := s.TakeAction(ctx, "web1", now.Add(2*time.Second))
	if err != nil || !found || r.ID != "first" || r.State != ActionDelivered {
		t.Fatalf("take: %+v %v %v", r, found, err)
	}
	// An agent that asks again does not have the first, so the next one is its turn. Another
	// system's question changes nothing.
	s.TakeAction(ctx, "other", now.Add(3*time.Second))
	if got, _ := s.Action(ctx, "first"); got.State != ActionDelivered {
		t.Errorf("another system asked, and the first is %s", got.State)
	}
	if r, found, err := s.TakeAction(ctx, "web1", now.Add(3*time.Second)); err != nil || !found || r.ID != "second" {
		t.Errorf("take again: %+v %v %v", r, found, err)
	}
	if got, _ := s.Action(ctx, "first"); got.State != ActionNoAnswer {
		t.Errorf("the agent asked again, and the first is %s", got.State)
	}
	// If it has it all the same, its answer is taken.
	if err := s.FinishAction(ctx, "first", "other", action.Result{Status: action.StatusDone}, now); !errors.Is(err, ErrState) {
		t.Errorf("another system finished it: %v", err)
	}
	if err := s.FinishAction(ctx, "first", "web1", action.Result{Status: action.StatusDone, Output: "ok"}, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishAction(ctx, "first", "web1", action.Result{Status: action.StatusDone}, now); !errors.Is(err, ErrState) {
		t.Errorf("finished twice: %v", err)
	}
	got, _ := s.Action(ctx, "first")
	if got.State != ActionDone || got.Result.Output != "ok" {
		t.Errorf("finished action %+v", got)
	}

	// One that is cancelled before it is picked up is not handed out.
	add("third", now.Add(2*time.Second))
	if err := s.CancelAction(ctx, "third", now); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := s.TakeAction(ctx, "web1", now.Add(5*time.Second)); found {
		t.Error("a cancelled action was handed out")
	}

	// One not picked up in time expires.
	add("late", now)
	if _, found, _ := s.TakeAction(ctx, "web1", now.Add(action.Lifetime+time.Second)); found {
		t.Error("an expired action was handed out")
	}
	if got, _ := s.Action(ctx, "late"); got.State != ActionExpired {
		t.Errorf("late action: %s", got.State)
	}

	// One picked up and never answered is marked so, and the queue moves on.
	add("lost", now.Add(time.Hour))
	add("next", now.Add(time.Hour+time.Second))
	if r, _, _ := s.TakeAction(ctx, "web1", now.Add(time.Hour+2*time.Second)); r.ID != "lost" {
		t.Fatalf("took %q", r.ID)
	}
	// "next" expired by then too, which is right: it was not delivered within its lifetime.
	s.SettleActions(ctx, now.Add(time.Hour+ActionAnswerTimeout+time.Minute))
	if got, _ := s.Action(ctx, "lost"); got.State != ActionNoAnswer {
		t.Errorf("lost action: %s", got.State)
	}
	// A late answer is still taken.
	if err := s.FinishAction(ctx, "lost", "web1", action.Result{Status: action.StatusFailed}, now.Add(3*time.Hour)); err != nil {
		t.Errorf("late result: %v", err)
	}

	list, err := s.RecentActions(ctx, "web1", 10)
	if err != nil || len(list) != 6 || list[0].ID != "next" {
		t.Errorf("recent: %d, first %v, %v", len(list), list, err)
	}
	if n, _ := s.CountActionsSince(ctx, "web1", now.Add(30*time.Minute)); n != 2 {
		t.Errorf("count since: %d", n)
	}
}

// Times with and without a fraction compare as times.
func TestFixedTimeOrder(t *testing.T) {
	a := time.Date(2026, 1, 1, 0, 0, 5, 0, time.UTC)
	b := a.Add(500 * time.Millisecond)
	if !(fixedTime(a) < fixedTime(b)) {
		t.Errorf("%s is not before %s", fixedTime(a), fixedTime(b))
	}
	back, err := parseTime(fixedTime(b))
	if err != nil || !back.Equal(b) {
		t.Errorf("round trip %v, %v", back, err)
	}
}
