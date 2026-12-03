package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/report"
	"github.com/valicm/upkeep/internal/store"
)

// reportSince is a report of pi, up since booted. With the zero time it is one of an agent
// before 0.5.2, which does not say.
func reportSince(booted time.Time) string {
	b, _ := json.Marshal(report.Report{Schema: report.Schema, System: report.System{Name: "pi", Kind: "linux", Source: "agent", Booted: booted}})
	return string(b)
}

// startReboot asks pi for a reboot, and its agent answers that it started one.
func (h *hub) startReboot(id string) {
	h.t.Helper()
	now := h.handClock.now()
	if err := h.st.AddAction(context.Background(), action.Action{ID: id, System: "pi", Kind: action.Reboot, RequestedBy: "alice",
		Issued: now, Expires: now.Add(action.Lifetime)}); err != nil {
		h.t.Fatal(err)
	}
	if status, body := h.agent(http.MethodGet, "/api/v1/actions", ""); status != http.StatusOK {
		h.t.Fatalf("take: %d %s", status, body)
	}
	res, _ := json.Marshal(action.Result{Status: action.StatusStarted, Started: now, Finished: now, Message: "upkeep-reboot.service started"})
	if status, body := h.agent(http.MethodPost, "/api/v1/actions/"+id+"/result", string(res)); status != http.StatusOK {
		h.t.Fatalf("result: %d %s", status, body)
	}
}

// report sends a report of pi, up since booted, and checks what state the reboots are in then.
func (h *hub) report(booted time.Time, want map[string]string) {
	h.t.Helper()
	if status, body := h.agent(http.MethodPost, "/api/v1/report", reportSince(booted)); status != http.StatusOK {
		h.t.Fatalf("report: %d %s", status, body)
	}
	for id, state := range want {
		if rec, err := h.st.Action(context.Background(), id); err != nil || rec.State != state {
			h.t.Errorf("%s: the reboot %s is %q, want %q (%v)", h.handClock.now().Format("15:04"), id, rec.State, state, err)
		}
	}
}

// settled are the lines of the activity log about reboots that were decided, newest first.
func settled(t *testing.T, st *store.SQLite) []store.AuditEntry {
	t.Helper()
	all, err := st.AuditLog(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AuditEntry
	for _, e := range all {
		if e.Event == "action done" || e.Event == "action failed" {
			out = append(out, e)
		}
	}
	return out
}

func TestReportSettlesReboots(t *testing.T) {
	h := newHub(t) // it is 09:00
	weeks := h.handClock.now().Add(-20 * 24 * time.Hour)
	h.report(weeks, nil)
	h.startReboot("r1")

	// The report on the way down still has the old boot time.
	h.handClock.add(30 * time.Second)
	h.report(weeks, map[string]string{"r1": store.ActionStarted})
	if lines := settled(t, h.st); len(lines) != 0 {
		t.Errorf("a line about a reboot that nobody knows about yet: %+v", lines)
	}
	// The first report after the reboot has the new one.
	h.handClock.add(2 * time.Minute)
	first := h.handClock.now().Add(-time.Minute)
	h.report(first, map[string]string{"r1": store.ActionDone})
	lines := settled(t, h.st)
	if len(lines) != 1 || lines[0].Event != "action done" || lines[0].User != "agent of pi" || lines[0].Address == "" ||
		lines[0].Detail != "pi: reboot (up since 2026-11-30 09:01 UTC)" || !lines[0].At.Equal(h.handClock.now()) {
		t.Errorf("the activity log says %+v", lines)
	}
	h.handClock.add(15 * time.Minute)
	h.report(first, map[string]string{"r1": store.ActionDone})

	// One that does not happen fails after three hours, not before.
	h.startReboot("r2")
	h.handClock.add(store.RebootTimeout - time.Minute)
	h.report(first, map[string]string{"r1": store.ActionDone, "r2": store.ActionStarted})
	if lines := settled(t, h.st); len(lines) != 1 {
		t.Errorf("lines were added without news: %+v", lines)
	}
	h.handClock.add(time.Minute)
	h.report(first, map[string]string{"r1": store.ActionDone, "r2": store.ActionFailed})
	lines = settled(t, h.st)
	if len(lines) != 2 || lines[0].Event != "action failed" || lines[0].User != "agent of pi" ||
		lines[0].Detail != "pi: reboot (not rebooted 3 hours after it started: up since 2026-11-30 09:01 UTC)" {
		t.Errorf("the activity log says %+v", lines)
	}
}

// An agent before 0.5.2 does not say when its machine booted: its reboots stay as they are, and
// its first report after its own update decides them.
func TestReportWithoutBootTime(t *testing.T) {
	h := newHub(t)
	h.startReboot("r1")
	for _, wait := range []time.Duration{2 * time.Minute, store.RebootTimeout, 30 * 24 * time.Hour} {
		h.handClock.add(wait)
		h.report(time.Time{}, map[string]string{"r1": store.ActionStarted})
	}
	if lines := settled(t, h.st); len(lines) != 0 {
		t.Errorf("the activity log says %+v", lines)
	}
	h.report(h.handClock.now().Add(-24*time.Hour), map[string]string{"r1": store.ActionDone})
	if lines := settled(t, h.st); len(lines) != 1 {
		t.Errorf("the activity log says %+v", lines)
	}
}

// With actions switched off nobody looks at the queue, whatever is still in it.
func TestReportWithActionsOff(t *testing.T) {
	h := newHub(t)
	h.startReboot("r1")
	a := testAPI(h.st)
	a.accounts = h.st
	post(t, a, piToken, reportSince(h.handClock.now().Add(time.Minute)), http.StatusOK)
	if rec, err := h.st.Action(context.Background(), "r1"); err != nil || rec.State != store.ActionStarted {
		t.Errorf("the reboot is %q, %v", rec.State, err)
	}
	if lines := settled(t, h.st); len(lines) != 0 {
		t.Errorf("the activity log says %+v", lines)
	}
}

// halfBroken stores no result, and settles one reboot and fails at the next.
type halfBroken struct{ store.Actions }

func (halfBroken) SettleReboots(_ context.Context, system string, _, _ time.Time) ([]store.ActionRecord, error) {
	return []store.ActionRecord{{
		Action: action.Action{ID: "r1", System: system, Kind: action.Reboot},
		State:  store.ActionDone, Result: action.Result{Status: action.StatusDone, Message: "up since then"},
	}}, errors.New("disk I/O error")
}

func (halfBroken) FinishAction(context.Context, string, string, action.Result, time.Time) error {
	return errors.New("disk I/O error")
}

// An agent keeps a result that the hub could not store, and forgets one that the hub refused.
func TestResultNotStored(t *testing.T) {
	h := newHub(t)
	a := testAPI(h.st)
	a.actions = halfBroken{h.st}
	for status, want := range map[string]int{"done": http.StatusInternalServerError, "perhaps": http.StatusBadRequest} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/actions/r1/result", strings.NewReader(`{"status":"`+status+`"}`))
		req.Header.Set("Authorization", "Bearer "+piToken)
		rec := httptest.NewRecorder()
		a.handler().ServeHTTP(rec, req)
		if rec.Code != want || strings.Contains(rec.Body.String(), "disk") {
			t.Errorf("%s: %d %s, want %d", status, rec.Code, rec.Body, want)
		}
	}
}

// The report is stored by then: what goes wrong with the reboots is the log's, not the agent's.
func TestReportWhenSettlingFails(t *testing.T) {
	h := newHub(t)
	var log bytes.Buffer
	a := testAPI(h.st)
	a.log = slog.New(slog.NewTextHandler(&log, nil))
	a.actions, a.accounts = halfBroken{h.st}, h.st
	post(t, a, piToken, reportSince(testNow.Add(-time.Hour)), http.StatusOK)
	if st, err := h.st.System(context.Background(), "pi"); err != nil || !st.Report.System.Booted.Equal(testNow.Add(-time.Hour)) {
		t.Errorf("the report is not stored: %+v, %v", st.Report.System, err)
	}
	for _, want := range []string{`level=ERROR msg="reboots not settled" system=pi error="disk I/O error"`,
		`level=INFO msg="action finished" system=pi id=r1 status=done message="up since then"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log lacks %s:\n%s", want, log.String())
		}
	}
	if lines := settled(t, h.st); len(lines) != 1 || lines[0].Detail != "pi: reboot (up since then)" {
		t.Errorf("the activity log says %+v", lines)
	}
}
