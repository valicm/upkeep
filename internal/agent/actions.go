package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/collect/containers"
	"github.com/valicm/upkeep/internal/osupdate"
	"github.com/valicm/upkeep/internal/report"
	"github.com/valicm/upkeep/internal/version"
)

// ActionsConfig is the [actions] table: what this machine lets the hub ask of it. Without the
// table the agent never asks the hub for work, and that is the default.
//
//	[actions]
//	keys = ["ed25519:..."]       # the hub's public key(s), from "upkeep server keygen"
//	units = ["caddy.service"]     # .service units the hub may restart
//	containers = ["wg-easy"]      # containers the hub may restart
//	recreate = []                 # containers the hub may pull again and recreate
//	os = "security"               # "off", "security" or "all"
//	reboot = false
//	reboot_unit = ""              # a unit of the machine's own that reboots safely
//	poll = "30s"                  # how often the agent asks the hub
type ActionsConfig struct {
	Keys       []string `toml:"keys"`
	Units      []string `toml:"units"`
	Containers []string `toml:"containers"`
	Recreate   []string `toml:"recreate"`
	OS         string   `toml:"os"`
	Reboot     bool     `toml:"reboot"`
	RebootUnit string   `toml:"reboot_unit"`
	Poll       Duration `toml:"poll"`
}

const (
	defaultPoll = 30 * time.Second
	minPoll     = 10 * time.Second
	// offPoll is how often an agent asks a hub that has actions off, or will not answer it.
	offPoll = 5 * time.Minute
	// offAfter is how many refusals in a row say so. One or two can be a hub that is being
	// deployed, and an action waits no longer than offPoll for its agent.
	offAfter = 3
	// clockSkew is how far the hub's clock may be from this machine's.
	clockSkew = 2 * time.Minute
	// How long each kind may run. An OS update runs in a unit of its own, and is watched for
	// almost as long as the hub waits for an answer (store.ActionAnswerTimeout, 90 minutes).
	actionTimeout   = 5 * time.Minute
	osUpdateTimeout = 85 * time.Minute
	// osUpdatePoll is how often systemd is asked about that unit, and osUpdateSilence how long
	// it may fail to answer: it does while it or D-Bus restarts, which an update can cause.
	osUpdatePoll    = 5 * time.Second
	osUpdateSilence = 5 * time.Minute
	// openKept is how long an action is kept whose result the hub does not have.
	openKept = 24 * time.Hour
	// seenKept is how many action IDs are remembered, so that none runs twice.
	seenKept = 500
	// rebootUnit is the unit that reboots when the machine names none of its own.
	rebootUnit = "upkeep-reboot.service"
)

// polkitHint ends the message about a unit that could not be started or restarted.
const polkitHint = " failed (is it in this machine's polkit rule? upkeep agent -print-polkit)"

// osUnit is the unit that installs updates of one mode, "security" or "all".
func osUnit(mode string) string { return "upkeep-os@" + mode + ".service" }

// osMode is the mode of a kind that installs updates, or "".
func osMode(k action.Kind) string {
	switch k {
	case action.OSSecurity:
		return "security"
	case action.OSUpgrade:
		return "all"
	}
	return ""
}

func (c *ActionsConfig) check() error {
	if len(c.Keys) == 0 {
		return errors.New("[actions] needs keys: the public key the hub signs with (upkeep server keygen prints it)")
	}
	for _, k := range c.Keys {
		if _, err := action.ParsePublicKey(k); err != nil {
			return fmt.Errorf("[actions] keys: %w", err)
		}
	}
	for _, list := range []struct {
		kind  action.Kind
		names []string
	}{{action.RestartUnit, c.Units}, {action.RestartContainer, c.Containers}, {action.RecreateContainer, c.Recreate}} {
		if len(list.names) > report.MaxActionTargets {
			return fmt.Errorf("[actions] lists at most %d of each", report.MaxActionTargets)
		}
		for _, n := range list.names {
			if err := action.CheckTarget(list.kind, n); err != nil {
				return fmt.Errorf("[actions]: %w", err)
			}
		}
	}
	switch c.OS {
	case "", "off", "security", "all":
	default:
		return fmt.Errorf("[actions] os must be \"off\", \"security\" or \"all\", not %q", c.OS)
	}
	if c.RebootUnit != "" {
		if err := action.CheckTarget(action.RestartUnit, c.RebootUnit); err != nil {
			return fmt.Errorf("[actions] reboot_unit: %w", err)
		}
	}
	if c.Poll.Duration == 0 {
		c.Poll.Duration = defaultPoll
	}
	if c.Poll.Duration < minPoll {
		return fmt.Errorf("[actions] poll %s is too short: the least is %s", c.Poll, minPoll)
	}
	return nil
}

// offer is what the report says this machine allows.
func (c *ActionsConfig) offer() *report.Actions {
	os := c.OS
	if os == "off" {
		os = ""
	}
	return &report.Actions{Units: c.Units, Containers: c.Containers, Recreate: c.Recreate, OS: os, Reboot: c.Reboot, Keys: c.Keys}
}

func (c *ActionsConfig) publicKeys() []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, k := range c.Keys {
		if pub, err := action.ParsePublicKey(k); err == nil {
			out = append(out, pub)
		}
	}
	return out
}

// actor asks the hub for actions and runs them. The functions are fields, so that tests need
// neither a machine to restart nor a hub.
type actor struct {
	name      string
	cfg       ActionsConfig
	keys      []ed25519.PublicKey
	sockets   []string
	base      string // the hub, "https://upkeep.example.net"
	tokenFile string
	client    *http.Client
	seen      *seenIDs
	open      *openAction // nil: every action that was taken is with the hub
	openPath  string      // where it is kept for the agent's next start; "": only in memory
	refusals  int         // how many times in a row the hub refused to answer, see offAfter

	ended    chan struct{} // told when the hub has a result: the next report is due
	now      func() time.Time
	logf     func(format string, args ...any)
	sleep    func(ctx context.Context, d time.Duration) bool
	command  func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
	readFile func(path string) (content []byte, written time.Time, err error)
	find     func(ctx context.Context, sockets []string, name string) (containers.Found, error)
	restart  func(ctx context.Context, f containers.Found) error
	pull     func(ctx context.Context, socket, image string) (string, error)
}

func newActor(name string, cfg Config, base string, logf func(string, ...any)) *actor {
	a := &actor{
		name: name, cfg: *cfg.Actions, keys: cfg.Actions.publicKeys(), sockets: containers.Sockets(cfg.Containers),
		base: base, tokenFile: cfg.TokenFile, seen: openSeen(stateDir()),
		client: &http.Client{
			Timeout:       sendTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now, logf: logf, sleep: sleep, command: runCommand, readFile: readFile,
		find: containers.Find, restart: containers.Restart, pull: containers.Pull, ended: make(chan struct{}, 1),
	}
	a.readOpen(stateDir())
	return a
}

// stateDir is the agent's state directory, from systemd's StateDirectory=, or "".
func stateDir() string {
	dirs := os.Getenv("STATE_DIRECTORY")
	first, _, _ := strings.Cut(dirs, ":")
	return first
}

// runCommand runs a program and returns what it printed, both streams together.
func runCommand(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

// readFile returns a file's content and when it was last written.
func readFile(path string) ([]byte, time.Time, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	content, err := os.ReadFile(path)
	return content, fi.ModTime(), err
}

// loop asks the hub for work until ctx ends.
func (a *actor) loop(ctx context.Context) {
	a.logf("actions: asking %s every %s; allowed: %s", a.base, a.cfg.Poll, a.allowedSummary())
	wait := a.cfg.Poll.Duration
	for ctx.Err() == nil {
		next, err := a.poll(ctx)
		if err != nil && ctx.Err() == nil {
			a.logf("actions: %v", err)
		}
		if next == 0 {
			next = wait
		}
		if !a.sleep(ctx, jitter(next)) {
			return
		}
	}
}

func (a *actor) allowedSummary() string {
	var parts []string
	for _, u := range a.cfg.Units {
		parts = append(parts, "restart "+u)
	}
	for _, c := range a.cfg.Containers {
		parts = append(parts, "restart container "+c)
	}
	for _, c := range a.cfg.Recreate {
		parts = append(parts, "recreate container "+c)
	}
	if o := a.cfg.OS; o == "security" || o == "all" {
		parts = append(parts, o+" updates")
	}
	if a.cfg.Reboot {
		parts = append(parts, "reboot")
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

// poll finishes the action that is open, asks once, runs what it is given, and says how long to
// wait before asking again: zero for the usual time.
func (a *actor) poll(ctx context.Context) (time.Duration, error) {
	if err := a.finishOpen(ctx); err != nil || a.open != nil {
		return 0, err
	}
	token, err := readToken(a.tokenFile)
	if err != nil {
		return offPoll, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/api/v1/actions", nil)
	if err != nil {
		return offPoll, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "upkeep-agent/"+version.Version)
	res, err := a.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("asking the hub for work: %w", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	refusals := a.refusals + 1
	a.refusals = 0
	switch res.StatusCode {
	case http.StatusNoContent:
		return 0, nil
	case http.StatusOK:
	case http.StatusNotFound, http.StatusForbidden, http.StatusUnauthorized:
		a.refusals = refusals
		err := fmt.Errorf("the hub answered %s: %s", res.Status, oneLine(string(body)))
		if refusals < offAfter {
			return 0, err
		}
		return offPoll, fmt.Errorf("%w (asking again in %s)", err, offPoll)
	default:
		return 0, fmt.Errorf("the hub answered %s: %s", res.Status, oneLine(string(body)))
	}
	var got struct {
		Action action.Signed `json:"action"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		return 0, fmt.Errorf("the hub's answer is not an action: %w", err)
	}
	id, res2 := a.handle(ctx, got.Action)
	if id == "" {
		return 0, errors.New("the hub sent an action that cannot be read: " + res2.Message)
	}
	if a.open == nil {
		// Refused, so there is nothing to go on with, only a result to deliver.
		a.open = &openAction{Action: action.Action{ID: id}, Started: a.now()}
	}
	return 0, a.finish(ctx, res2)
}

// finishOpen goes on with the action that is open: the agent was stopped while it ran, or the
// hub could not be told how it ended.
func (a *actor) finishOpen(ctx context.Context) error {
	o := a.open
	switch {
	case o == nil:
		return nil
	case a.now().Sub(o.Started) > openKept:
		a.logf("actions: %s is given up: the hub could not be told about it within %s", o.Action.ID, openKept)
		a.keep(nil)
		return nil
	case o.Result.Status != "":
		return a.deliver(ctx)
	}
	if mode := osMode(o.Action.Kind); mode != "" {
		a.logf("actions: going on with %s (%s)", o.Action.Kind, o.Action.ID)
		return a.finish(ctx, a.watch(ctx, mode, o.Started))
	}
	return a.finish(ctx, action.Result{Status: action.StatusFailed, Started: o.Started, Finished: a.now(),
		Message: "the agent was stopped while it ran, and nobody knows whether it worked"})
}

// finish ends the open action with its result, and delivers that. A result without a status
// means that the agent is being stopped: the action stays open then, for the next start.
func (a *actor) finish(ctx context.Context, r action.Result) error {
	if r.Status == "" {
		return nil
	}
	a.logf("actions: %s %s", a.open.Action.ID, describe(r))
	a.open.Result = r
	a.keep(a.open)
	return a.deliver(ctx)
}

func describe(r action.Result) string {
	s := r.Status
	if r.Message != "" {
		s += ": " + r.Message
	}
	return s
}

// handle checks an action and runs it. It returns the action's ID and the result, which has no
// status when the agent was stopped meanwhile. The ID of an action whose signature is bad is
// read without trusting it, only to tell the hub that it was refused: the hub then shows why,
// instead of waiting for an answer that never comes.
func (a *actor) handle(ctx context.Context, s action.Signed) (string, action.Result) {
	refuse := func(why string) action.Result {
		return action.Result{Status: action.StatusRefused, Message: why}
	}
	act, err := action.Verify(a.keys, s)
	if err != nil {
		return unverifiedID(s), refuse(err.Error())
	}
	now := a.now()
	switch {
	case act.System != a.name:
		return act.ID, refuse("it is for " + act.System + ", and this machine is " + a.name)
	case now.After(act.Expires.Add(clockSkew)):
		return act.ID, refuse("it expired at " + act.Expires.Format(time.RFC3339))
	case act.Issued.After(now.Add(clockSkew)):
		return act.ID, refuse("it was issued in the future; check the clocks of this machine and the hub")
	case !a.cfg.offer().Allows(act.Kind, act.Target):
		return act.ID, refuse(strings.TrimSpace("this machine's [actions] does not allow " + string(act.Kind) + " " + act.Target))
	}
	if err := action.CheckTarget(act.Kind, act.Target); err != nil {
		return act.ID, refuse(err.Error())
	}
	a.keep(&openAction{Action: act, Started: now})
	if !a.seen.add(act.ID) {
		return act.ID, refuse("it ran here before")
	}
	a.logf("actions: running %s for %s (%s)", strings.TrimSpace(string(act.Kind)+" "+act.Target), act.RequestedBy, act.ID)
	return act.ID, a.run(ctx, act, now)
}

func unverifiedID(s action.Signed) string {
	raw, err := base64.StdEncoding.DecodeString(s.Payload)
	if err != nil {
		return ""
	}
	var id struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &id) != nil || len(id.ID) > 64 {
		return ""
	}
	return id.ID
}

// run does an action that passed every check. The result has no status when the agent was
// stopped meanwhile, which is when stop ends.
func (a *actor) run(stop context.Context, act action.Action, started time.Time) action.Result {
	ctx, cancel := context.WithTimeout(stop, actionTimeout)
	defer cancel()
	var r action.Result
	switch act.Kind {
	case action.RestartUnit:
		r = a.restartUnit(ctx, act.Target, nil)
	case action.RestartContainer:
		r = a.restartContainer(ctx, act.Target)
	case action.RecreateContainer:
		r = a.recreateContainer(ctx, act.Target)
	case action.OSSecurity, action.OSUpgrade:
		mode := osMode(act.Kind)
		out, err := a.systemctl(ctx, "start", "--no-block", osUnit(mode))
		if err == nil {
			return a.watch(stop, mode, started)
		}
		r = failed(err, out, "systemctl start "+osUnit(mode)+polkitHint)
	case action.Reboot:
		r = a.reboot(ctx)
	default:
		r = action.Result{Status: action.StatusRefused, Message: "this agent does not know " + string(act.Kind)}
	}
	r.Started, r.Finished = started, a.now()
	if ctx.Err() != nil && r.Status == action.StatusFailed {
		if stop.Err() != nil {
			return action.Result{} // it was cut off, and may have worked all the same
		}
		r.Message = fmt.Sprintf("did not finish within %s: %s", actionTimeout, r.Message)
	}
	return r
}

// failed is a result for a command that went wrong.
func failed(err error, out []byte, what string) action.Result {
	r := action.Result{Status: action.StatusFailed, Message: what + ": " + oneLine(err.Error()), Output: action.Tail(out)}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		r.Exit = exit.ExitCode()
	}
	return r
}

func (a *actor) systemctl(ctx context.Context, args ...string) ([]byte, error) {
	return a.command(ctx, nil, "systemctl", args...)
}

// restartUnit restarts a unit and says whether it came back. before is output of what led up
// to it, to keep in the result.
func (a *actor) restartUnit(ctx context.Context, unit string, before []byte) action.Result {
	out, err := a.systemctl(ctx, "restart", unit)
	out = append(before, out...)
	if err != nil {
		return failed(err, out, "systemctl restart "+unit+polkitHint)
	}
	state, _ := a.systemctl(ctx, "is-active", unit)
	s := strings.TrimSpace(string(state))
	if s != "active" {
		return action.Result{Status: action.StatusFailed, Message: unit + " was restarted and is " + s + " now", Output: action.Tail(out)}
	}
	return action.Result{Status: action.StatusDone, Message: unit + " is active", Output: action.Tail(out)}
}

func (a *actor) restartContainer(ctx context.Context, name string) action.Result {
	f, err := a.find(ctx, a.sockets, name)
	if err != nil {
		return action.Result{Status: action.StatusFailed, Message: oneLine(err.Error())}
	}
	if unit := f.Unit(); unit != "" {
		// Restarting it behind systemd's back would leave the unit and the container out of step.
		return a.restartUnit(ctx, unit, nil)
	}
	if err := a.restart(ctx, f); err != nil {
		return action.Result{Status: action.StatusFailed, Message: oneLine(err.Error())}
	}
	return action.Result{Status: action.StatusDone, Message: name + " was restarted through " + f.Engine}
}

func (a *actor) recreateContainer(ctx context.Context, name string) action.Result {
	f, err := a.find(ctx, a.sockets, name)
	if err != nil {
		return action.Result{Status: action.StatusFailed, Message: oneLine(err.Error())}
	}
	if c, ok := f.Compose(); ok && f.Engine == "docker" {
		args := []string{"compose", "-p", c.Project, "--project-directory", c.Dir}
		for _, file := range c.Files {
			args = append(args, "-f", file)
		}
		env := []string{"DOCKER_HOST=unix://" + f.Socket}
		pulled, err := a.command(ctx, env, "docker", append(slices.Clone(args), "pull", c.Service)...)
		if err != nil {
			return failed(err, pulled, "docker compose pull "+c.Service+" failed")
		}
		up, err := a.command(ctx, env, "docker", append(slices.Clone(args), "up", "-d", "--no-deps", c.Service)...)
		out := append(pulled, up...)
		if err != nil {
			return failed(err, out, "docker compose up "+c.Service+" failed")
		}
		return action.Result{Status: action.StatusDone, Message: c.Service + " of " + c.Project + " was pulled and recreated", Output: action.Tail(out)}
	}
	if unit := f.Unit(); unit != "" {
		// A Quadlet unit replaces its container when it starts, from the image as it is now.
		said, err := a.pull(ctx, f.Socket, f.Image)
		if err != nil {
			return action.Result{Status: action.StatusFailed, Message: oneLine(err.Error())}
		}
		r := a.restartUnit(ctx, unit, []byte(f.Image+": "+said+"\n"))
		if r.Status == action.StatusDone {
			r.Message = f.Image + " pulled; " + r.Message
		}
		return r
	}
	return action.Result{Status: action.StatusRefused,
		Message: name + " was made neither by Docker Compose nor by a systemd unit, so there is nothing to recreate it from"}
}

// watch asks systemd about an OS update until its unit has ended, and says how it went.
// "systemctl start" would wait for that too, but it returns early when the update replaces
// systemd. The result has no status when ctx ended first. The update does not mind: it goes
// on, and the agent's next start watches it further.
func (a *actor) watch(ctx context.Context, mode string, started time.Time) action.Result {
	unit := osUnit(mode)
	answered := a.now()
	seen := false // at work
	for ctx.Err() == nil {
		state, err := a.showUnit(ctx, unit)
		now := a.now()
		if err == nil {
			answered = now
		}
		switch {
		case ctx.Err() != nil:
		case err == nil && !running(state):
			return a.osEnded(mode, started, state, seen)
		case err == nil && now.Sub(started) >= osUpdateTimeout:
			return a.osFailed(mode, started, fmt.Sprintf("still running after %.0f minutes: see journalctl -u %s and %s on the machine",
				osUpdateTimeout.Minutes(), unit, osupdate.LogFile(mode)))
		case now.Sub(answered) >= osUpdateSilence:
			return a.osFailed(mode, started, fmt.Sprintf("systemd has not said for %.0f minutes how %s is doing: %v", osUpdateSilence.Minutes(), unit, err))
		}
		seen = seen || state["ActiveState"] == "activating"
		a.sleep(ctx, osUpdatePoll)
	}
	return action.Result{}
}

// showUnit asks systemd how a unit is doing. systemctl prints NAME=VALUE lines in an order of
// its own.
func (a *actor) showUnit(ctx context.Context, unit string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := a.systemctl(ctx, "show", "-p", "ActiveState", "-p", "Job", "-p", "Result", "-p", "ExecMainStatus", unit)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, oneLine(string(out)))
	}
	state := map[string]string{}
	for line := range strings.Lines(string(out)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		state[name] = value
	}
	if state["ActiveState"] == "" {
		return nil, errors.New("systemctl show did not name its state")
	}
	return state, nil
}

// running reports whether a unit is at work or about to be. Right after "start --no-block" it
// can still be inactive, or failed from an earlier run, with its job waiting.
func running(state map[string]string) bool {
	switch state["ActiveState"] {
	case "activating", "deactivating", "reloading":
		return true
	}
	return state["Job"] != "" && state["Job"] != "0"
}

// osEnded says how an OS update went whose unit has ended. systemd remembers a failure. A unit
// that ended well it forgets, and then says the same about it as about one that never ran. When
// nobody saw it at work, the log decides: it must be of this run, and complete.
func (a *actor) osEnded(mode string, started time.Time, state map[string]string, seen bool) action.Result {
	unit := osUnit(mode)
	see := ": see journalctl -u " + unit + " on the machine"
	if state["ActiveState"] == "failed" {
		why := unit + " failed: " + state["Result"]
		if s := state["ExecMainStatus"]; s != "0" { // 0 when another of the unit's commands failed
			why += ", status " + s
		}
		r := a.osFailed(mode, started, why+see)
		if state["Result"] == "exit-code" {
			r.Exit, _ = strconv.Atoi(state["ExecMainStatus"])
		}
		return r
	}
	log, err := a.osLog(mode, started)
	switch {
	case seen: // whatever its log looks like: the disk may be full, or the clock was set back
	case err != nil:
		return a.osFailed(mode, started, unit+" ended and left no log ("+err.Error()+")"+see)
	case !osupdate.Finished(log):
		return a.osFailed(mode, started, unit+" ended without finishing"+see)
	}
	// Not more than that: the machine's own settings can hold packages back.
	what := "the package manager finished without an error"
	if osupdate.OldLists(log) {
		what += ", but could not fetch every package list"
	}
	return action.Result{Status: action.StatusDone, Started: started, Finished: a.now(), Message: what, Output: action.Tail(log)}
}

// osFailed is the result of an OS update that went wrong, with the end of its log.
func (a *actor) osFailed(mode string, started time.Time, why string) action.Result {
	log, _ := a.osLog(mode, started)
	return action.Result{Status: action.StatusFailed, Started: started, Finished: a.now(), Message: why, Output: action.Tail(log)}
}

// osLog is the log of an OS update that began at started. One that was last written before that
// is of an earlier run. File times are a little behind the clock.
func (a *actor) osLog(mode string, started time.Time) ([]byte, error) {
	path := osupdate.LogFile(mode)
	log, written, err := a.readFile(path)
	if err != nil {
		return nil, err
	}
	if written.Before(started.Add(-time.Second)) {
		return nil, fmt.Errorf("%s is of an earlier run", path)
	}
	return log, nil
}

func (a *actor) reboot(ctx context.Context) action.Result {
	unit := a.cfg.RebootUnit
	if unit == "" {
		unit = rebootUnit
	}
	// --no-block: the reboot waits a minute, and this result is sent in it.
	out, err := a.systemctl(ctx, "start", "--no-block", unit)
	if err != nil {
		return failed(err, out, "systemctl start "+unit+polkitHint)
	}
	return action.Result{Status: action.StatusStarted, Message: unit + " started; the next report's boot time confirms the reboot", Output: action.Tail(out)}
}

// deliver sends the result of the open action. It stays open until the hub took the result or
// never will: the next poll sends it again.
func (a *actor) deliver(ctx context.Context) error {
	err := a.report(ctx, a.open.Action.ID, a.open.Result)
	var no *refused
	if err == nil || errors.As(err, &no) {
		a.keep(nil)
	}
	if err == nil {
		select {
		case a.ended <- struct{}{}:
		default: // told already
		}
	}
	return err
}

// report sends a result, trying again for a while if the hub is away: the hub shows "no
// answer" until it has one.
func (a *actor) report(ctx context.Context, id string, r action.Result) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	wait := firstRetry
	for attempt := 1; ; attempt++ {
		code, err := a.sendResult(ctx, id, body)
		if err == nil {
			return nil
		}
		err = fmt.Errorf("the result of %s was not delivered: %w", id, err)
		switch {
		case ctx.Err() != nil:
			return err
		case code == http.StatusBadRequest, code == http.StatusConflict, code == http.StatusRequestEntityTooLarge:
			return &refused{err.Error()} // it says so again
		case attempt >= 8 && code >= 300 && code < 500 && code != http.StatusTooManyRequests:
			// A hub that is being deployed, or a proxy in front of it, says such things for a
			// while. After ten minutes it is meant, and other actions wait for this one.
			return &refused{err.Error()}
		case attempt >= 8:
			return err
		}
		a.logf("actions: %v (trying again in %s)", err, wait)
		if !a.sleep(ctx, wait) {
			return err
		}
		wait = min(wait*2, maxRetry)
	}
}

// sendResult makes one attempt. code is the answer's status, or 0 when there was no answer.
func (a *actor) sendResult(ctx context.Context, id string, body []byte) (code int, err error) {
	token, err := readToken(a.tokenFile)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/api/v1/actions/"+url.PathEscape(id)+"/result", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "upkeep-agent/"+version.Version)
	res, err := a.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	said, _ := io.ReadAll(io.LimitReader(res.Body, 512))
	if res.StatusCode < 300 {
		return res.StatusCode, nil
	}
	return res.StatusCode, fmt.Errorf("the hub answered %s: %s", res.Status, oneLine(string(said)))
}

// openAction is an action this agent took and whose result the hub does not have yet.
type openAction struct {
	Action  action.Action `json:"action"`
	Started time.Time     `json:"started"`
	Result  action.Result `json:"result,omitzero"` // no status: there is none yet
}

// readOpen reads the action that was open when the agent was stopped, if there was one.
func (a *actor) readOpen(dir string) {
	if dir == "" {
		return
	}
	a.openPath = filepath.Join(dir, "action-open.json")
	raw, err := os.ReadFile(a.openPath)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var o openAction
	if err == nil {
		err = json.Unmarshal(raw, &o)
	}
	if err == nil && o.Action.ID == "" {
		err = errors.New("it names no action")
	}
	if err != nil {
		a.logf("actions: %s cannot be read and is dropped: %v", a.openPath, err)
		a.keep(nil)
		return
	}
	a.open = &o
}

// keep remembers the open action, for the agent's next start too. nil forgets it.
func (a *actor) keep(o *openAction) {
	a.open = o
	switch {
	case a.openPath == "":
	case o == nil:
		os.Remove(a.openPath)
	default:
		if err := writeState(a.openPath, o); err != nil {
			a.logf("actions: the agent's next start will not know of %s: %v", o.Action.ID, err)
		}
	}
}

// writeState writes v to a file in the state directory, beside it first and then over it, so
// that a crash leaves the old file or the new one. The new one is on the disk when it returns: a
// machine that loses power a moment later still has it.
func writeState(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// seenIDs remembers which actions ran, in the state directory when there is one, so that one
// handed out twice, or replayed, never runs twice.
type seenIDs struct {
	mu   sync.Mutex
	path string // "": only in memory
	ids  []string
}

func openSeen(dir string) *seenIDs {
	s := &seenIDs{}
	if dir == "" {
		return s
	}
	s.path = filepath.Join(dir, "actions-seen.json")
	if raw, err := os.ReadFile(s.path); err == nil {
		json.Unmarshal(raw, &s.ids)
	}
	return s
}

// add remembers id and reports whether it was new.
func (s *seenIDs) add(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.ids, id) {
		return false
	}
	s.ids = append(s.ids, id)
	if len(s.ids) > seenKept {
		s.ids = s.ids[len(s.ids)-seenKept:]
	}
	if s.path != "" {
		writeState(s.path, s.ids)
	}
	return true
}

// polkitRule is the rule that lets the agent's user start and restart exactly what [actions]
// allows, and nothing else. It is written from the configuration, so that the two cannot
// drift: "upkeep agent -print-polkit" prints it. Containers run by a systemd unit are
// restarted through that unit, so their units are asked for and added.
func polkitRule(ctx context.Context, cfg ActionsConfig, user string, sockets []string,
	find func(context.Context, []string, string) (containers.Found, error)) (string, []string) {
	restart := map[string]bool{}
	start := map[string]bool{}
	var notes []string
	for _, u := range cfg.Units {
		restart[u] = true
	}
	for _, name := range append(slices.Clone(cfg.Containers), cfg.Recreate...) {
		f, err := find(ctx, sockets, name)
		switch {
		case err != nil:
			notes = append(notes, fmt.Sprintf("container %s: %v; if a systemd unit runs it, add that unit to units", name, err))
		case f.Unit() != "":
			restart[f.Unit()] = true
		}
	}
	switch cfg.OS {
	case "all":
		start[osUnit("all")] = true
		fallthrough
	case "security":
		start[osUnit("security")] = true
	}
	if cfg.Reboot {
		if cfg.RebootUnit != "" {
			start[cfg.RebootUnit] = true
		} else {
			start[rebootUnit] = true
		}
	}
	list := func(m map[string]bool) string {
		var names []string
		for n := range m {
			q, _ := json.Marshal(n)
			names = append(names, string(q))
		}
		sort.Strings(names)
		return "[" + strings.Join(names, ", ") + "]"
	}
	userJSON, _ := json.Marshal(user)
	rule := fmt.Sprintf(`// /etc/polkit-1/rules.d/50-upkeep-agent.rules
// Written by "upkeep agent -print-polkit" from [actions] in agent.toml. Write it again after
// changing that table: the agent's user may start and restart exactly these units.
polkit.addRule(function (action, subject) {
  if (action.id !== "org.freedesktop.systemd1.manage-units" || subject.user !== %s) {
    return polkit.Result.NOT_HANDLED;
  }
  var allowed = {
    "restart": %s,
    "start": %s
  };
  var units = allowed[action.lookup("verb")];
  if (units && units.indexOf(action.lookup("unit")) >= 0) {
    return polkit.Result.YES;
  }
  return polkit.Result.NOT_HANDLED;
});
`, userJSON, list(restart), list(start))
	return rule, notes
}
