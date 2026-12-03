package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/store"
)

// maxResultBytes is far more than a result needs: its output is cut to 4 KiB by the agent.
const maxResultBytes = 64 << 10

// actionFor answers an agent that asks whether there is something to do. Only a system's own
// token may ask, and it is only ever told about its own system: the shared token reports for
// many machines, so it could not say which one is asking.
//
//	GET /api/v1/actions   200 {"action": <action.Signed>}, or 204 when there is nothing.
func (a *api) actionFor(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r, http.MethodGet) {
		return
	}
	_, system, ok := a.bearer(r)
	if !ok {
		a.unauthorized(w, r)
		return
	}
	if a.actionKey == nil || a.actions == nil {
		refuse(w, http.StatusNotFound, "actions are not switched on on this server ([actions] key_file)")
		return
	}
	if system == "" {
		refuse(w, http.StatusForbidden, "actions are only handed out to a system's own token ([tokens]), not to the shared one")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	rec, found, err := a.actions.TakeAction(ctx, system, a.now())
	if err != nil {
		a.log.Error("action not handed out", "system", system, "error", err)
		refuse(w, http.StatusInternalServerError, "the queue could not be read")
		return
	}
	if !found {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	signed, err := action.Sign(a.actionKey, rec.Action)
	if err != nil {
		a.log.Error("action not signed", "id", rec.ID, "error", err)
		refuse(w, http.StatusInternalServerError, "the action could not be signed")
		return
	}
	a.log.Info("action handed out", "system", system, "id", rec.ID, "kind", rec.Kind, "target", rec.Target)
	respond(w, http.StatusOK, map[string]action.Signed{"action": signed})
}

// actionResult takes what an agent says about an action it was handed.
//
//	POST /api/v1/actions/<id>/result   an action.Result; 200 when stored, 409 when the action
//	                                    is not one this system has open.
func (a *api) actionResult(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r, http.MethodPost) {
		return
	}
	_, system, ok := a.bearer(r)
	if !ok {
		a.unauthorized(w, r)
		return
	}
	if a.actions == nil {
		refuse(w, http.StatusNotFound, "actions are not switched on on this server")
		return
	}
	if system == "" {
		refuse(w, http.StatusForbidden, "a result needs the system's own token")
		return
	}
	id, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/actions/"), "/")
	if id == "" || rest != "result" {
		refuse(w, http.StatusNotFound, "POST /api/v1/actions/<id>/result")
		return
	}
	var res action.Result
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxResultBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil {
		refuse(w, http.StatusBadRequest, "the body is not a result: "+err.Error())
		return
	}
	switch res.Status {
	case action.StatusDone, action.StatusFailed, action.StatusRefused, action.StatusStarted:
	default:
		refuse(w, http.StatusBadRequest, "the body is not a result: unknown status "+res.Status)
		return
	}
	res.Output = action.Tail([]byte(res.Output))
	if len(res.Message) > 500 {
		res.Message = res.Message[:500]
	}
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	err := a.actions.FinishAction(ctx, id, system, res, a.now())
	switch {
	case errors.Is(err, store.ErrState):
		refuse(w, http.StatusConflict, "no open action "+id+" of "+system)
		return
	case err != nil:
		a.log.Error("action result not stored", "id", id, "error", err)
		// Not a 4xx: the agent would throw the result away. This way it sends it again.
		refuse(w, http.StatusInternalServerError, "the result could not be stored")
		return
	}
	a.log.Info("action finished", "system", system, "id", id, "status", res.Status, "message", res.Message)
	if a.accounts != nil {
		rec, err := a.actions.Action(ctx, id)
		detail := system
		if err == nil {
			detail += ": " + string(rec.Kind)
			if rec.Target != "" {
				detail += " " + rec.Target
			}
		}
		if res.Message != "" {
			detail += " (" + res.Message + ")"
		}
		a.accounts.Audit(ctx, store.AuditEntry{At: a.now(), User: "agent of " + system, Address: r.RemoteAddr,
			Event: "action " + res.Status, Detail: detail})
	}
	respond(w, http.StatusOK, map[string]string{"status": "stored"})
}

// settleReboots decides the reboots the system was asked for, now that its report says when it
// booted. The report is stored already, so an error is only logged: the next one tries again.
func (a *api) settleReboots(ctx context.Context, r *http.Request, system string, booted time.Time) {
	settled, err := a.actions.SettleReboots(ctx, system, booted, a.now())
	if err != nil {
		a.log.Error("reboots not settled", "system", system, "error", err)
	}
	for _, rec := range settled {
		a.log.Info("action finished", "system", system, "id", rec.ID, "status", rec.Result.Status, "message", rec.Result.Message)
		if a.accounts != nil {
			a.accounts.Audit(ctx, store.AuditEntry{At: a.now(), User: "agent of " + system, Address: r.RemoteAddr,
				Event: "action " + rec.Result.Status, Detail: system + ": " + string(rec.Kind) + " (" + rec.Result.Message + ")"})
		}
	}
}
