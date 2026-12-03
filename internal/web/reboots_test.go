package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/report"
)

// A reboot that was started is still open, and looks like it. It is done once the machine is
// known to have booted.
func TestStartedRebootIsNotDone(t *testing.T) {
	h, cookie, st := signedIn(t)
	ctx := context.Background()
	st.CancelAction(ctx, "a1", loginNow) // what signedIn left in the queue
	st.AddAction(ctx, action.Action{ID: "r1", System: "web1", Kind: action.Reboot, RequestedBy: "alice", Issued: loginNow, Expires: loginNow.Add(action.Lifetime)})
	if rec, found, err := st.TakeAction(ctx, "web1", loginNow); err != nil || !found || rec.ID != "r1" {
		t.Fatalf("take: %+v %v %v", rec, found, err)
	}
	if err := st.FinishAction(ctx, "r1", "web1", action.Result{Status: action.StatusStarted, Finished: loginNow, Message: "upkeep-reboot.service started"}, loginNow); err != nil {
		t.Fatal(err)
	}
	check := func(wants ...string) {
		t.Helper()
		for _, target := range []string{"/systems/web1", "/activity"} {
			page := getAs(h, cookie, target).Body.String()
			for _, want := range wants {
				if !strings.Contains(page, want) {
					t.Errorf("%s lacks %s", target, want)
				}
			}
		}
	}
	check(`<span class="m m-info">started</span>`, "upkeep-reboot.service started")

	if recs, err := st.SettleReboots(ctx, "web1", loginNow.Add(time.Minute), loginNow.Add(2*time.Minute)); err != nil || len(recs) != 1 {
		t.Fatalf("settle: %+v, %v", recs, err)
	}
	check(`<span class="m m-ok">done</span>`, "up since 2026-11-30 09:01 UTC")
}

// A system's page says since when the machine is up, when its report does.
func TestUpSince(t *testing.T) {
	h, cookie, st := signedIn(t)
	if page := getAs(h, cookie, "/systems/web1").Body.String(); strings.Contains(page, "Up since") {
		t.Error("the page has a boot time that nobody reported")
	}
	if err := st.SaveReport(context.Background(), &report.Report{Schema: report.Schema, Sent: loginNow,
		System: report.System{Name: "web1", Kind: "linux", Source: "agent", Booted: loginNow.Add(-5 * time.Hour)}}, loginNow); err != nil {
		t.Fatal(err)
	}
	want := `<dt>Up since</dt>
<dd><time datetime="2026-11-30T04:00:00Z" title="2026-11-30 04:00:00 UTC">5 h ago</time> <span class="mu">2026-11-30 04:00:00 UTC</span></dd>`
	if page := getAs(h, cookie, "/systems/web1").Body.String(); !strings.Contains(page, want) {
		t.Errorf("the page lacks %s", want)
	}
}
