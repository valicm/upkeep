package store

import (
	"context"
	"errors"
	"path/filepath"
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

func TestSessionsAndFailures(t *testing.T) {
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

	for i := 1; i <= 3; i++ {
		n, err := s.Failure(ctx, "user:bob", now.Add(time.Duration(i)*time.Second), 15*time.Minute)
		if err != nil || n != i {
			t.Fatalf("failure %d: %d, %v", i, n, err)
		}
	}
	if n, _, _ := s.Failures(ctx, "user:bob", now.Add(time.Minute), 15*time.Minute); n != 3 {
		t.Errorf("%d failures", n)
	}
	// Past the window the count starts again.
	if n, _ := s.Failure(ctx, "user:bob", now.Add(20*time.Minute), 15*time.Minute); n != 1 {
		t.Errorf("after the window: %d", n)
	}
	s.ClearFailures(ctx, "user:bob")
	if n, _, _ := s.Failures(ctx, "user:bob", now.Add(20*time.Minute), 15*time.Minute); n != 0 {
		t.Errorf("after clearing: %d", n)
	}

	s.Audit(ctx, AuditEntry{At: now, User: "bob", Event: "sign-in"})
	s.Audit(ctx, AuditEntry{At: now.Add(time.Second), User: "bob", Event: "sign-out"})
	log, err := s.AuditLog(ctx, 10)
	if err != nil || len(log) != 2 || log[0].Event != "sign-out" {
		t.Errorf("audit %+v, %v", log, err)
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
	// Nothing more while the first is unanswered.
	if _, found, _ := s.TakeAction(ctx, "web1", now.Add(3*time.Second)); found {
		t.Error("a second action was handed out while the first was running")
	}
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

	// The second one, cancelled before it is picked up, is not handed out.
	if err := s.CancelAction(ctx, "second", now); err != nil {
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
	if err != nil || len(list) != 5 || list[0].ID != "next" {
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
