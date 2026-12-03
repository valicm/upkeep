package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/model"
	"github.com/valicm/upkeep/internal/store"
)

const (
	// maxActionsPerHour is how many actions one system may be asked for in an hour.
	maxActionsPerHour = 10
	recentActions     = 10
)

// Actions is what lets the dashboard ask agents to do things. It needs a Login with Accounts:
// nobody acts without having signed in with a code.
type Actions struct {
	Queue store.Actions
	Key   string // the hub's public key, as agents are configured with it
}

// offeredAction is one button on a system's page.
type offeredAction struct {
	Kind    action.Kind
	Title   string
	Target  string
	Weighty bool
	Href    string // the confirm page
}

// actionRow is one action in a list.
type actionRow struct {
	ID          string
	System      string
	SystemHref  string
	Title       string
	Target      string
	By          string
	Issued      timeView
	Finished    timeView
	State       string
	Tone        string
	Message     string
	Output      string
	Cancellable bool
	CancelHref  string
}

// actionsView is the "Actions" section of a system's page.
type actionsView struct {
	On        bool // actions are switched on for this dashboard
	Offered   []offeredAction
	Untrusted bool   // the machine does not trust this hub's key
	Key       string // that key, to put into the machine's agent.toml
	Recent    []actionRow
	CSRF      string
}

func actionTone(state string) string {
	switch state {
	case store.ActionDone:
		return "ok"
	case store.ActionPending, store.ActionDelivered, store.ActionStarted, store.ActionCancelled:
		return "info"
	case store.ActionExpired, store.ActionRefused, store.ActionNoAnswer:
		return "warn"
	}
	return "crit"
}

func (d *dashboard) rows(root string, records []store.ActionRecord, now time.Time) []actionRow {
	out := make([]actionRow, 0, len(records))
	for _, rec := range records {
		row := actionRow{
			ID: rec.ID, System: rec.System, SystemHref: systemHref(root, rec.System),
			Title: rec.Kind.Title(), Target: rec.Target, By: rec.RequestedBy,
			Issued: newTimeView(rec.Issued, now), Finished: newTimeView(rec.FinishedAt, now),
			State: rec.State, Tone: actionTone(rec.State),
			Message: rec.Result.Message, Output: rec.Result.Output,
			Cancellable: rec.State == store.ActionPending,
		}
		row.CancelHref = systemHref(root, rec.System) + "/actions/" + url.PathEscape(rec.ID) + "/cancel"
		out = append(out, row)
	}
	return out
}

// actionsFor builds the Actions section of one system's page.
func (d *dashboard) actionsFor(r *http.Request, st model.SystemState, root string, now time.Time) actionsView {
	v := viewerOf(r)
	if d.opts.Actions.Queue == nil || v == nil {
		return actionsView{}
	}
	out := actionsView{On: true, CSRF: v.CSRF, Key: d.opts.Actions.Key}
	name := st.Report.System.Name
	offer := st.Report.Actions
	if offer != nil {
		out.Untrusted = !slices.Contains(offer.Keys, d.opts.Actions.Key)
		base := systemHref(root, name) + "/actions/new?"
		add := func(k action.Kind, target string) {
			q := url.Values{"kind": {string(k)}}
			if target != "" {
				q.Set("target", target)
			}
			out.Offered = append(out.Offered, offeredAction{Kind: k, Title: k.Title(), Target: target, Weighty: k.Weighty(), Href: base + q.Encode()})
		}
		for _, u := range offer.Units {
			add(action.RestartUnit, u)
		}
		for _, c := range offer.Containers {
			add(action.RestartContainer, c)
		}
		for _, c := range offer.Recreate {
			add(action.RecreateContainer, c)
		}
		for _, k := range []action.Kind{action.OSSecurity, action.OSUpgrade, action.Reboot} {
			if offer.Allows(k, "") {
				add(k, "")
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	if err := d.opts.Actions.Queue.SettleActions(ctx, now); err != nil {
		slog.Error("web: settle actions", "err", err)
	}
	recs, err := d.opts.Actions.Queue.RecentActions(ctx, name, recentActions)
	if err != nil {
		slog.Error("web: read actions", "system", name, "err", err)
	}
	out.Recent = d.rows(root, recs, now)
	return out
}

// what says in a sentence what an action does on the machine.
func what(k action.Kind, target string) string {
	switch k {
	case action.RestartUnit:
		return "systemctl restart " + target + " on the machine."
	case action.RestartContainer:
		return "Restart the container " + target + ": through its systemd unit when it has one, otherwise through Docker or Podman."
	case action.RecreateContainer:
		return "Pull the image of " + target + " again and recreate the container from it, through Docker Compose or its Quadlet unit."
	case action.OSSecurity:
		return "Install the pending security updates with the machine's package manager."
	case action.OSUpgrade:
		return "Install every pending package, without prompts, keeping the configuration files that were changed."
	case action.Reboot:
		return "Reboot the machine, at least a minute after the agent reports that it started. Through the machine's own reboot unit when it names one."
	}
	return string(k)
}

type confirmPage struct {
	page
	System     string
	SystemHref string
	Kind       action.Kind
	Title      string
	Target     string
	What       string
	NeedsCode  bool
	CSRF       string
	PostHref   string
	Error      string
}

// offerOf checks that the system's latest report offers kind on target, and answers when not.
func (d *dashboard) offerOf(w http.ResponseWriter, r *http.Request, name string, kind action.Kind, target string) (model.SystemState, bool) {
	if d.opts.Actions.Queue == nil || viewerOf(r) == nil {
		d.notFound(w, r)
		return model.SystemState{}, false
	}
	if err := action.CheckTarget(kind, target); err != nil {
		d.message(w, r, http.StatusBadRequest, "Not possible", capitalize(err.Error())+".")
		return model.SystemState{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	st, err := d.opts.Store.System(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		d.unknownSystem(w, r, name)
		return model.SystemState{}, false
	}
	if err != nil {
		slog.Error("web: read a system", "system", name, "err", err)
		d.message(w, r, http.StatusInternalServerError, "Something went wrong", "The system could not be read.")
		return model.SystemState{}, false
	}
	if st.Report.System.Source != "agent" || !st.Report.Actions.Allows(kind, target) {
		d.message(w, r, http.StatusForbidden, "Not allowed",
			"The latest report of "+name+" does not allow this. What a machine allows is in [actions] of its agent.toml.")
		return model.SystemState{}, false
	}
	return st, true
}

func (d *dashboard) confirmFor(r *http.Request, name string, kind action.Kind, target string) confirmPage {
	p := d.page(r, d.opts.Now(), "", kind.Title()+" on "+name)
	p.Live = false
	v := viewerOf(r)
	return confirmPage{
		page: p, System: name, SystemHref: systemHref(p.Root, name), Kind: kind, Title: kind.Title(), Target: target,
		What: what(kind, target), NeedsCode: kind.Weighty() && !v.recently, CSRF: v.CSRF,
		PostHref: systemHref(p.Root, name) + "/actions",
	}
}

func (d *dashboard) confirmAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	kind, target := action.Kind(r.URL.Query().Get("kind")), r.URL.Query().Get("target")
	if _, ok := d.offerOf(w, r, name, kind, target); ok {
		d.render(w, r, http.StatusOK, "confirm", d.confirmFor(r, name, kind, target))
	}
}

func newActionID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (d *dashboard) requestAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	kind, target := action.Kind(r.PostFormValue("kind")), r.PostFormValue("target")
	if _, ok := d.offerOf(w, r, name, kind, target); !ok {
		return
	}
	v := viewerOf(r)
	now := d.opts.Now()
	// A double click makes the browser give up the first request. What that one began with a
	// right code has to be finished all the same.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), storeTimeout)
	defer cancel()
	again := func(status int, why string) {
		pg := d.confirmFor(r, name, kind, target)
		pg.Error = why
		d.render(w, r, status, "confirm", pg)
	}

	if kind.Weighty() && !v.recently {
		n, ok, err := d.codeAgain(ctx, v, r.PostFormValue("code"), now)
		if err != nil {
			slog.Error("web: check a code", "err", err)
			again(http.StatusInternalServerError, "The code could not be checked. The server's log says why.")
			return
		}
		if !ok && n < maxWrong {
			d.audit(r, v.Name, "code refused", fmt.Sprintf("%s: %s", name, kind))
			again(http.StatusUnauthorized, "The code is not right, or was used already. Wait for the next one.")
			return
		}
		if !ok {
			// Codes that were on their way with the last one end here too, without a line each.
			if n == maxWrong {
				d.audit(r, v.Name, "code refused", fmt.Sprintf("%s: %s (wrong %d times, signed out)", name, kind, n))
			}
			d.endSession(w, r, v)
			d.signedOut(w, r)
			return
		}
	}

	n, err := d.opts.Actions.Queue.CountActionsSince(ctx, name, now.Add(-time.Hour))
	if err != nil {
		slog.Error("web: count actions", "err", err)
		again(http.StatusInternalServerError, "The action could not be queued. The server's log says why.")
		return
	}
	if n >= maxActionsPerHour {
		again(http.StatusTooManyRequests, fmt.Sprintf("%s was asked for %d actions in the last hour, which is the most allowed.", name, n))
		return
	}
	a := action.Action{ID: newActionID(), System: name, Kind: kind, Target: target, RequestedBy: v.Name,
		Issued: now.UTC(), Expires: now.Add(action.Lifetime).UTC()}
	if err := d.opts.Actions.Queue.AddAction(ctx, a); err != nil {
		slog.Error("web: queue an action", "err", err)
		again(http.StatusInternalServerError, "The action could not be queued. The server's log says why.")
		return
	}
	detail := name + ": " + string(kind)
	if target != "" {
		detail += " " + target
	}
	d.audit(r, v.Name, "action requested", detail)
	seeOther(w, systemHref(rootFor(r), name)+"#actions")
}

func (d *dashboard) cancelAction(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r)
	if d.opts.Actions.Queue == nil || v == nil {
		d.notFound(w, r)
		return
	}
	name, id := r.PathValue("name"), r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	rec, err := d.opts.Actions.Queue.Action(ctx, id)
	if err != nil || rec.System != name {
		d.message(w, r, http.StatusNotFound, "Not found", "There is no such action.")
		return
	}
	if err := d.opts.Actions.Queue.CancelAction(ctx, id, d.opts.Now()); err != nil {
		d.message(w, r, http.StatusConflict, "Too late", "The agent has picked the action up already.")
		return
	}
	d.audit(r, v.Name, "action cancelled", name+": "+string(rec.Kind)+" "+rec.Target)
	seeOther(w, systemHref(rootFor(r), name)+"#actions")
}

type auditRow struct {
	At      timeView
	User    string
	Address string
	Event   string
	Detail  string
}

type activityPage struct {
	page
	Actions []actionRow
	Log     []auditRow
	CSRF    string
}

func (d *dashboard) activity(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r)
	if v == nil {
		d.notFound(w, r)
		return
	}
	now := d.opts.Now()
	p := d.page(r, now, "activity", "Activity")
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	out := activityPage{page: p, CSRF: v.CSRF}
	if q := d.opts.Actions.Queue; q != nil {
		q.SettleActions(ctx, now)
		recs, err := q.RecentActions(ctx, "", 50)
		if err != nil {
			slog.Error("web: read actions", "err", err)
		}
		out.Actions = d.rows(p.Root, recs, now)
	}
	entries, err := d.opts.Login.Accounts.AuditLog(ctx, 200)
	if err != nil {
		slog.Error("web: read the activity log", "err", err)
	}
	for _, e := range entries {
		out.Log = append(out.Log, auditRow{At: newTimeView(e.At, now), User: e.User, Address: e.Address, Event: e.Event, Detail: e.Detail})
	}
	d.render(w, r, http.StatusOK, "activity", out)
}
