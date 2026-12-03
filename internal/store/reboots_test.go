package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/report"
)

// started queues an action, hands it out two seconds before at, and stores that its agent
// started it at that moment. It returns the action as it is stored then.
func started(t *testing.T, s *SQLite, id, system string, kind action.Kind, at time.Time, change func(*action.Result)) ActionRecord {
	t.Helper()
	ctx := context.Background()
	a := action.Action{ID: id, System: system, Kind: kind, RequestedBy: "alice", Issued: at.Add(-10 * time.Second), Expires: at.Add(action.Lifetime)}
	if kind.HasTarget() {
		a.Target = "caddy.service"
	}
	if err := s.AddAction(ctx, a); err != nil {
		t.Fatal(err)
	}
	if r, found, err := s.TakeAction(ctx, system, at.Add(-2*time.Second)); err != nil || !found || r.ID != id {
		t.Fatalf("take %s: %+v %v %v", id, r, found, err)
	}
	res := action.Result{Status: action.StatusStarted, Started: at.Add(-time.Second), Finished: at,
		Message: "upkeep-reboot.service started", Output: "what systemctl printed"}
	if change != nil {
		change(&res)
	}
	if err := s.FinishAction(ctx, id, system, res, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	return stored(t, s, id)
}

func stored(t *testing.T, s *SQLite, id string) ActionRecord {
	t.Helper()
	r, err := s.Action(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSettleReboots(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 500_000_000, time.UTC)
	weeks := at.Add(-20 * 24 * time.Hour)
	noFinished := func(r *action.Result) { r.Finished = time.Time{} }
	tests := []struct {
		name    string
		result  func(*action.Result)
		booted  time.Time
		now     time.Time
		state   string // "" when it must stay as it is
		message string
	}{
		{name: "booted after it was started", booted: at.Add(90 * time.Second), now: at.Add(5 * time.Minute),
			state: ActionDone, message: "up since 2026-11-30 10:01 UTC"},
		{name: "the time is in the hub's zone", booted: at.Add(90 * time.Second), now: at.Add(5 * time.Minute).In(time.FixedZone("CET", 3600)),
			state: ActionDone, message: "up since 2026-11-30 11:01 CET"},
		{name: "a first report weeks later", booted: at.Add(90 * time.Second), now: at.Add(30 * 24 * time.Hour),
			state: ActionDone, message: "up since 2026-11-30 10:01 UTC"},
		{name: "too early to say", booted: weeks, now: at.Add(30 * time.Second)},
		{name: "a machine that waits for its own work", booted: weeks, now: at.Add(RebootTimeout - 3*time.Second)},
		{name: "too late", booted: weeks, now: at.Add(RebootTimeout),
			state: ActionFailed, message: "not rebooted 3 hours after it started: up since 2026-11-10 10:00 UTC"},
		{name: "a container that is back at once, with a boot time in whole seconds", booted: at.Add(-3500 * time.Millisecond), now: at.Add(time.Minute),
			state: ActionDone, message: "up since 2026-11-30 09:59 UTC"},
		{name: "booted just before it was handed out", booted: at.Add(-4 * time.Second), now: at.Add(time.Minute)},
		{name: "its clock was fast until the reboot", result: func(r *action.Result) { r.Finished = at.Add(10 * time.Minute) }, booted: at.Add(90 * time.Second), now: at.Add(5 * time.Minute),
			state: ActionDone, message: "up since 2026-11-30 10:01 UTC"},
		{name: "its clock was slow until the reboot", result: func(r *action.Result) { r.Finished = at.Add(-10 * time.Minute) }, booted: at.Add(90 * time.Second), now: at.Add(5 * time.Minute),
			state: ActionDone, message: "up since 2026-11-30 10:01 UTC"},
		{name: "its clock is slow all the time", result: func(r *action.Result) { r.Finished = at.Add(-10 * time.Minute) }, booted: at.Add(-8 * time.Minute), now: at.Add(5 * time.Minute),
			state: ActionDone, message: "up since 2026-11-30 09:52 UTC"},

		{name: "no time in the result, and booted after it was handed out", result: noFinished, booted: at.Add(-time.Second), now: at.Add(time.Minute),
			state: ActionDone, message: "up since 2026-11-30 09:59 UTC"},
		{name: "no time in the result, and too early to say", result: noFinished, booted: weeks, now: at.Add(RebootTimeout - 3*time.Second)},
		{name: "no time in the result, and too late", result: noFinished, booted: weeks, now: at.Add(RebootTimeout - 2*time.Second),
			state: ActionFailed, message: "not rebooted 3 hours after it started: up since 2026-11-10 10:00 UTC"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := openTest(t)
			want := started(t, s, "r1", "pi", action.Reboot, at, tt.result)
			settled, err := s.SettleReboots(context.Background(), "pi", tt.booted, tt.now)
			if err != nil {
				t.Fatal(err)
			}
			got := stored(t, s, "r1")
			if tt.state == "" {
				if len(settled) != 0 || got != want {
					t.Errorf("changed %+v\ngot  %+v\nwant %+v", settled, got, want)
				}
				return
			}
			// Everything but these four stays what it was.
			want.State, want.Result.Status, want.Result.Message = tt.state, tt.state, tt.message
			want.FinishedAt = got.FinishedAt
			if got != want || !got.FinishedAt.Equal(tt.now) {
				t.Errorf("got  %+v\nwant %+v, finished %s", got, want, tt.now)
			}
			if len(settled) != 1 || settled[0].ID != "r1" || settled[0].State != tt.state || settled[0].Result != want.Result || !settled[0].FinishedAt.Equal(tt.now) {
				t.Errorf("returned %+v", settled)
			}
			// It is settled once: no later report changes it, and no second result.
			for _, booted := range []time.Time{weeks, at.Add(time.Hour)} {
				if again, err := s.SettleReboots(context.Background(), "pi", booted, at.Add(60*24*time.Hour)); err != nil || len(again) != 0 {
					t.Errorf("settled again: %+v, %v", again, err)
				}
			}
			if err := s.FinishAction(context.Background(), "r1", "pi", action.Result{Status: action.StatusStarted}, at.Add(time.Hour)); !errors.Is(err, ErrState) {
				t.Errorf("a second result: %v", err)
			}
			if again := stored(t, s, "r1"); again != got {
				t.Errorf("changed later: %+v", again)
			}
		})
	}
}

// One boot confirms every reboot that was started before it, and nothing else: not one that was
// started later, not another system's, and nothing that is not a reboot or not started.
func TestSettleRebootsLeavesTheRest(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	started(t, s, "first", "pi", action.Reboot, at, nil)
	started(t, s, "second", "pi", action.Reboot, at.Add(10*time.Minute), nil)
	rest := []ActionRecord{
		started(t, s, "later", "pi", action.Reboot, at.Add(time.Hour), nil),
		started(t, s, "other-system", "web1", action.Reboot, at, nil),
		started(t, s, "other-kind", "pi", action.RestartUnit, at, nil),
		started(t, s, "os", "pi", action.OSUpgrade, at, nil),
	}
	for _, status := range []string{action.StatusDone, action.StatusFailed, action.StatusRefused} {
		rest = append(rest, started(t, s, status, "pi", action.Reboot, at, func(r *action.Result) { r.Status = status }))
	}
	for _, id := range []string{"delivered", "pending", "cancelled"} {
		if err := s.AddAction(ctx, action.Action{ID: id, System: "pi", Kind: action.Reboot, RequestedBy: "alice", Issued: at, Expires: at.Add(action.Lifetime)}); err != nil {
			t.Fatal(err)
		}
		if id == "delivered" {
			if _, found, err := s.TakeAction(ctx, "pi", at); !found || err != nil {
				t.Fatal(found, err)
			}
		}
	}
	if err := s.CancelAction(ctx, "cancelled", at); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"delivered", "pending", "cancelled"} {
		rest = append(rest, stored(t, s, id))
	}

	settled, err := s.SettleReboots(ctx, "pi", at.Add(30*time.Minute), at.Add(40*time.Minute))
	if err != nil || len(settled) != 2 || settled[0].ID != "first" || settled[1].ID != "second" {
		t.Fatalf("settled %+v, %v", settled, err)
	}
	for _, id := range []string{"first", "second"} {
		if got := stored(t, s, id); got.State != ActionDone {
			t.Errorf("%s is %s", id, got.State)
		}
	}
	for _, want := range rest {
		if got := stored(t, s, want.ID); got != want {
			t.Errorf("%s changed:\ngot  %+v\nwant %+v", want.ID, got, want)
		}
	}

	// The next boot confirms the later one.
	settled, err = s.SettleReboots(ctx, "pi", at.Add(62*time.Minute), at.Add(70*time.Minute))
	if err != nil || len(settled) != 1 || settled[0].ID != "later" || settled[0].State != ActionDone {
		t.Errorf("settled %+v, %v", settled, err)
	}
}

// Reports that come in together settle each reboot once, and none of them fails because another
// connection wrote in between.
func TestSettleRebootsAtOnce(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	const systems, reports = 10, 16
	for i := range systems {
		for _, id := range []string{"a", "b"} {
			started(t, s, fmt.Sprint(id, i), fmt.Sprint("pi", i), action.Reboot, at, nil)
		}
	}
	var mu sync.Mutex
	settled := map[string]int{}
	var wg sync.WaitGroup
	for range reports {
		wg.Go(func() {
			for i := range systems {
				system := fmt.Sprint("pi", i)
				rep := &report.Report{Schema: report.Schema, System: report.System{Name: system, Kind: "linux", Source: "agent"}}
				if err := s.SaveReport(ctx, rep, at); err != nil {
					t.Errorf("save: %v", err)
				}
				recs, err := s.SettleReboots(ctx, system, at.Add(time.Minute), at.Add(5*time.Minute))
				if err != nil {
					t.Errorf("settle: %v", err)
				}
				mu.Lock()
				for _, r := range recs {
					settled[r.ID]++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	for i := range systems {
		for _, id := range []string{fmt.Sprint("a", i), fmt.Sprint("b", i)} {
			if got := stored(t, s, id); settled[id] != 1 || got.State != ActionDone {
				t.Errorf("%s was settled %d times and is %s", id, settled[id], got.State)
			}
		}
	}
}
