package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/collect/containers"
	"github.com/valicm/upkeep/internal/osupdate"
)

var actNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// What "systemctl show" says about the unit of an OS update, as systemd 255 and 257 print it.
const (
	unitGone    = "Result=success\nExecMainStatus=0\nActiveState=inactive\nJob=\n" // it ended well, or never ran
	unitQueued  = "Result=success\nExecMainStatus=0\nActiveState=inactive\nJob=944\n"
	unitWorking = "Result=success\nExecMainStatus=0\nActiveState=activating\nJob=944\n"
	unitFailed  = "Result=exit-code\nExecMainStatus=1\nActiveState=failed\nJob=\n"
)

// fakeMachine records the commands an actor runs and answers them.
type fakeMachine struct {
	mu       sync.Mutex
	clock    time.Time // moves when the actor sleeps
	ran      []string
	fail     map[string]error // by command line
	active   string           // what "systemctl is-active" prints
	shows    []string         // what "systemctl show" prints, one after the other; "" when it fails
	found    map[string]containers.Found
	restarts []string
	pulls    []string
	files    map[string]string
	written  map[string]time.Time // when the files were; just now unless it is here
}

func (m *fakeMachine) command(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	line := strings.Join(append([]string{name}, args...), " ")
	if len(env) > 0 {
		line = strings.Join(env, " ") + " " + line
	}
	m.ran = append(m.ran, line)
	if err := m.fail[line]; err != nil {
		return []byte("it went wrong\n"), err
	}
	if len(args) > 0 && args[0] == "is-active" {
		return []byte(m.active + "\n"), nil
	}
	if len(args) > 0 && args[0] == "show" {
		said := m.shows[0]
		if len(m.shows) > 1 {
			m.shows = m.shows[1:]
		}
		if said == "" {
			return []byte("Failed to get properties: Message recipient disconnected from message bus without replying\n"), errors.New("exit status 1")
		}
		return []byte(said), nil
	}
	return []byte("ok: " + line + "\n"), nil
}

func newTestActor(t *testing.T, cfg ActionsConfig) (*actor, *fakeMachine, ed25519.PrivateKey) {
	t.Helper()
	priv, pub := action.NewKey()
	key, _ := action.ParsePrivateKey(priv)
	cfg.Keys = append(cfg.Keys, pub)
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	m := &fakeMachine{clock: actNow, active: "active", shows: []string{unitWorking, unitGone}, fail: map[string]error{},
		found: map[string]containers.Found{}, files: map[string]string{}, written: map[string]time.Time{}}
	dir := t.TempDir()
	a := &actor{
		name: "web1", cfg: cfg, keys: cfg.publicKeys(), sockets: []string{"/run/test.sock"}, seen: openSeen(dir),
		now: func() time.Time { return m.clock }, logf: t.Logf,
		sleep:   func(ctx context.Context, d time.Duration) bool { m.clock = m.clock.Add(d); return ctx.Err() == nil },
		command: m.command,
		readFile: func(p string) ([]byte, time.Time, error) {
			s, ok := m.files[p]
			if !ok {
				return nil, time.Time{}, os.ErrNotExist
			}
			if at, ok := m.written[p]; ok {
				return []byte(s), at, nil
			}
			return []byte(s), m.clock, nil
		},
		find: func(_ context.Context, _ []string, name string) (containers.Found, error) {
			if f, ok := m.found[name]; ok {
				return f, nil
			}
			return containers.Found{}, errors.New("no container called " + name)
		},
		restart: func(_ context.Context, f containers.Found) error { m.restarts = append(m.restarts, f.Name); return nil },
		pull: func(_ context.Context, _, image string) (string, error) {
			m.pulls = append(m.pulls, image)
			return "Downloaded newer image", nil
		},
	}
	a.readOpen(dir)
	return a, m, key
}

// startedAgain is the actor of the agent's next start, which has the same state directory.
func startedAgain(a *actor) *actor {
	b := *a
	b.seen, b.open, b.refusals = openSeen(filepath.Dir(a.openPath)), nil, 0
	b.readOpen(filepath.Dir(a.openPath))
	return &b
}

func signed(t *testing.T, key ed25519.PrivateKey, a action.Action) action.Signed {
	t.Helper()
	if a.ID == "" {
		a.ID = "id-" + string(a.Kind) + a.Target
	}
	if a.System == "" {
		a.System = "web1"
	}
	if a.Issued.IsZero() {
		a.Issued, a.Expires = actNow.Add(-time.Minute), actNow.Add(4*time.Minute)
	}
	a.RequestedBy = "alice"
	s, err := action.Sign(key, a)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestActorRefuses(t *testing.T) {
	a, m, key := newTestActor(t, ActionsConfig{Units: []string{"caddy.service"}})
	_, otherPriv := func() (string, ed25519.PrivateKey) {
		p, _ := action.NewKey()
		k, _ := action.ParsePrivateKey(p)
		return p, k
	}()
	ctx := context.Background()

	for _, c := range []struct {
		name string
		s    action.Signed
		why  string
	}{
		{"another key", signed(t, otherPriv, action.Action{Kind: action.RestartUnit, Target: "caddy.service"}), "not signed by a key"},
		{"another system", signed(t, key, action.Action{System: "web2", Kind: action.RestartUnit, Target: "caddy.service"}), "it is for web2"},
		{"expired", signed(t, key, action.Action{Kind: action.RestartUnit, Target: "caddy.service",
			Issued: actNow.Add(-time.Hour), Expires: actNow.Add(-time.Hour + action.Lifetime)}), "expired"},
		{"from the future", signed(t, key, action.Action{Kind: action.RestartUnit, Target: "caddy.service",
			Issued: actNow.Add(time.Hour), Expires: actNow.Add(time.Hour + action.Lifetime)}), "in the future"},
		{"a unit not listed", signed(t, key, action.Action{Kind: action.RestartUnit, Target: "sshd.service"}), "does not allow"},
		{"a reboot not allowed", signed(t, key, action.Action{Kind: action.Reboot}), "does not allow reboot"},
	} {
		id, r := a.handle(ctx, c.s)
		if r.Status != action.StatusRefused || !strings.Contains(r.Message, c.why) || strings.HasSuffix(r.Message, " ") || id == "" {
			t.Errorf("%s: %q %+v", c.name, id, r)
		}
	}
	if len(m.ran) != 0 {
		t.Errorf("something ran: %v", m.ran)
	}

	// The same action twice runs once.
	s := signed(t, key, action.Action{Kind: action.RestartUnit, Target: "caddy.service"})
	if _, r := a.handle(ctx, s); r.Status != action.StatusDone {
		t.Fatalf("first time: %+v", r)
	}
	if _, r := a.handle(ctx, s); r.Status != action.StatusRefused || !strings.Contains(r.Message, "ran here before") {
		t.Errorf("second time: %+v", r)
	}
	// Remembered across a restart of the agent too.
	again := openSeen(filepath.Dir(a.seen.path))
	if again.add("id-restart-unitcaddy.service") {
		t.Error("the state directory forgot the action")
	}
}

func TestActorRuns(t *testing.T) {
	ctx := context.Background()
	a, m, key := newTestActor(t, ActionsConfig{
		Units: []string{"caddy.service"}, Containers: []string{"wg-easy", "plain"}, Recreate: []string{"gitea", "wg-easy", "plain"},
		OS: "all", Reboot: true,
	})
	m.found["wg-easy"] = containers.Found{Name: "wg-easy", Image: "ghcr.io/wg-easy/wg-easy:15", Engine: "podman", Socket: "/run/p.sock",
		Labels: map[string]string{containers.UnitLabel: "wg-easy.service"}}
	m.found["plain"] = containers.Found{Name: "plain", Engine: "docker", Socket: "/var/run/docker.sock"}
	m.found["gitea"] = containers.Found{Name: "gitea", Engine: "docker", Socket: "/var/run/docker.sock", Labels: map[string]string{
		"com.docker.compose.project": "git", "com.docker.compose.project.working_dir": "/srv/git",
		"com.docker.compose.project.config_files": "/srv/git/compose.yaml", "com.docker.compose.service": "gitea"}}
	m.files[osupdate.LogFile("all")] = "Setting up openssl (3.5.4)\nupkeep: finished\n"

	run := func(k action.Kind, target string) action.Result {
		t.Helper()
		_, r := a.handle(ctx, signed(t, key, action.Action{Kind: k, Target: target}))
		return r
	}
	last := func() string { return m.ran[len(m.ran)-1] }

	if r := run(action.RestartUnit, "caddy.service"); r.Status != action.StatusDone || r.Started.IsZero() {
		t.Errorf("restart unit: %+v", r)
	}
	// A container run by a unit is restarted through the unit.
	if r := run(action.RestartContainer, "wg-easy"); r.Status != action.StatusDone || !strings.Contains(strings.Join(m.ran, "|"), "systemctl restart wg-easy.service") {
		t.Errorf("restart a Quadlet container: %+v, ran %v", r, m.ran)
	}
	// One without a unit through the runtime.
	if r := run(action.RestartContainer, "plain"); r.Status != action.StatusDone || len(m.restarts) != 1 {
		t.Errorf("restart a plain container: %+v", r)
	}
	// Compose: pull and up for that one service.
	if r := run(action.RecreateContainer, "gitea"); r.Status != action.StatusDone {
		t.Errorf("recreate with compose: %+v", r)
	}
	if want := "DOCKER_HOST=unix:///var/run/docker.sock docker compose -p git --project-directory /srv/git -f /srv/git/compose.yaml up -d --no-deps gitea"; last() != want {
		t.Errorf("compose up:\n got %s\nwant %s", last(), want)
	}
	// Quadlet: pull the image, then restart the unit.
	if r := run(action.RecreateContainer, "wg-easy"); r.Status != action.StatusDone || len(m.pulls) != 1 || m.pulls[0] != "ghcr.io/wg-easy/wg-easy:15" {
		t.Errorf("recreate with a unit: %+v, pulls %v", r, m.pulls)
	}
	// Neither: nothing to recreate it from.
	if r := run(action.RecreateContainer, "plain"); r.Status != action.StatusRefused {
		t.Errorf("recreate a plain container: %+v", r)
	}
	if r := run(action.OSUpgrade, ""); r.Status != action.StatusDone || !strings.Contains(strings.Join(m.ran, "|"), "systemctl start --no-block upkeep-os@all.service") || !strings.Contains(r.Output, "openssl") {
		t.Errorf("os upgrade: %+v, ran %v", r, m.ran)
	}
	if r := run(action.Reboot, ""); r.Status != action.StatusStarted || last() != "systemctl start --no-block upkeep-reboot.service" {
		t.Errorf("reboot: %+v, last %q", r, last())
	}

	// A unit that does not come back is a failure, and so is a command that fails.
	m.active = "failed"
	if r := run(action.RestartUnit, "caddy.service"); r.Status != action.StatusRefused {
		// The same signed action again: refused as a repeat, which is right.
		t.Errorf("a repeat: %+v", r)
	}
	_, r := a.handle(ctx, signed(t, key, action.Action{ID: "fresh", Kind: action.RestartUnit, Target: "caddy.service"}))
	if r.Status != action.StatusFailed || !strings.Contains(r.Message, "is failed now") {
		t.Errorf("a unit that stays down: %+v", r)
	}
	m.fail["systemctl start --no-block upkeep-os@security.service"] = errors.New("exit status 1")
	_, r = a.handle(ctx, signed(t, key, action.Action{ID: "sec", Kind: action.OSSecurity}))
	if r.Status != action.StatusFailed || !strings.Contains(r.Message, "upkeep-os@security.service failed (is it in this machine's polkit rule?") {
		t.Errorf("an update that cannot be started: %+v", r)
	}
	m.fail["systemctl start --no-block upkeep-reboot.service"] = errors.New("exit status 1")
	_, r = a.handle(ctx, signed(t, key, action.Action{ID: "boot", Kind: action.Reboot}))
	if r.Status != action.StatusFailed || !strings.Contains(r.Message, "upkeep-reboot.service failed (is it in this machine's polkit rule?") {
		t.Errorf("a reboot that cannot be started: %+v", r)
	}
}

// How an OS update ended is known from systemd and from the log, not from "systemctl start".
func TestActorWatchesUpdates(t *testing.T) {
	const complete = "Setting up openssl (3.5.4)\nupkeep: finished\n"
	const unfetched = "W: Failed to fetch https://deb.example.net/dists/trixie/InRelease  Temporary failure resolving 'deb.example.net'\n" +
		"W: Some index files failed to download. They have been ignored, or old ones used instead.\n"
	for _, c := range []struct {
		name    string
		shows   []string
		log     string
		written time.Duration // after the action began; 0 for when the log is read
		status  string
		message string
		output  string
		took    time.Duration
	}{
		{name: "its job is still queued", shows: []string{unitQueued, unitQueued, unitWorking, unitGone}, log: complete,
			status: action.StatusDone, message: "the package manager finished without an error", output: complete, took: 15 * time.Second},
		{name: "it failed before, and its job is queued", shows: []string{strings.Replace(unitFailed, "Job=", "Job=648", 1), unitWorking, unitGone}, log: complete,
			status: action.StatusDone, message: "the package manager finished without an error", output: complete, took: 10 * time.Second},
		{name: "systemd restarts", shows: []string{unitWorking, "", "", "Job=944\n", unitWorking, unitGone}, log: complete,
			status: action.StatusDone, message: "the package manager finished without an error", output: complete, took: 25 * time.Second},
		{name: "systemd stays away", shows: []string{unitWorking, ""}, log: "Setting up openssl",
			status: action.StatusFailed, message: "systemd has not said for 5 minutes how upkeep-os@all.service is doing: exit status 1: Failed to get properties", output: "Setting up openssl", took: 5 * time.Minute},
		{name: "a log just before the action began, as file times can be", shows: []string{unitGone}, log: complete, written: -900 * time.Millisecond,
			status: action.StatusDone, message: "the package manager finished without an error", output: complete},
		{name: "an old log, so it never ran", shows: []string{unitGone}, log: complete, written: -2 * time.Second,
			status: action.StatusFailed, message: "upkeep-os@all.service ended and left no log (/var/log/upkeep/os-all.log is of an earlier run): see journalctl -u upkeep-os@all.service"},
		{name: "no log", shows: []string{unitGone},
			status: action.StatusFailed, message: "upkeep-os@all.service ended and left no log (file does not exist): see journalctl -u upkeep-os@all.service"},
		{name: "cut off while nobody looked", shows: []string{unitGone}, log: "Unpacking openssl (3.5.4) ...\n",
			status: action.StatusFailed, message: "upkeep-os@all.service ended without finishing: see journalctl -u upkeep-os@all.service", output: "Unpacking openssl (3.5.4) ...\n"},
		{name: "the log's disk was full", shows: []string{unitWorking, unitGone}, log: "Unpacking openssl (3.5.4) ...\n",
			status: action.StatusDone, message: "the package manager finished without an error", output: "Unpacking openssl (3.5.4) ...\n", took: 5 * time.Second},
		{name: "the clock was set back", shows: []string{unitWorking, unitGone}, log: complete, written: -time.Hour,
			status: action.StatusDone, message: "the package manager finished without an error", took: 5 * time.Second},
		{name: "no list could be fetched", shows: []string{unitWorking, unitGone}, log: "$ apt-get update\n" + unfetched + complete,
			status: action.StatusDone, message: "the package manager finished without an error, but could not fetch every package list", output: "$ apt-get update\n" + unfetched + complete, took: 5 * time.Second},
		{name: "failed", shows: []string{unitWorking, unitFailed}, log: "E: no space\nupkeep: apt-get update: exit status 100\n",
			status: action.StatusFailed, message: "upkeep-os@all.service failed: exit-code, status 1: see journalctl -u upkeep-os@all.service on the machine", output: "E: no space\nupkeep: apt-get update: exit status 100\n", took: 5 * time.Second},
		{name: "failed before it wrote a log", shows: []string{unitFailed}, log: complete, written: -time.Hour,
			status: action.StatusFailed, message: "upkeep-os@all.service failed: exit-code, status 1"},
		{name: "a command of the machine's own refused it", shows: []string{unitWorking, strings.Replace(unitFailed, "Status=1", "Status=0", 1)}, log: "a backup is running\n",
			status: action.StatusFailed, message: "upkeep-os@all.service failed: exit-code: see journalctl -u upkeep-os@all.service on the machine", output: "a backup is running\n", took: 5 * time.Second},
		{name: "still at work", shows: []string{unitWorking}, log: "Unpacking openssl (3.5.4) ...\n",
			status: action.StatusFailed, message: "still running after 85 minutes: see journalctl -u upkeep-os@all.service and /var/log/upkeep/os-all.log", output: "Unpacking openssl (3.5.4) ...\n", took: 85 * time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, m, key := newTestActor(t, ActionsConfig{OS: "all"})
			m.shows = c.shows
			if c.log != "" {
				m.files[osupdate.LogFile("all")] = c.log
			}
			if c.written != 0 {
				m.written[osupdate.LogFile("all")] = actNow.Add(c.written)
			}
			_, r := a.handle(context.Background(), signed(t, key, action.Action{Kind: action.OSUpgrade}))
			if r.Status != c.status || !strings.HasPrefix(r.Message, c.message) || r.Status == action.StatusDone && r.Message != c.message || r.Output != c.output {
				t.Errorf("got %+v", r)
			}
			if !r.Started.Equal(actNow) || r.Finished.Sub(actNow) != c.took {
				t.Errorf("it ran from %s to %s, want %s from %s", r.Started, r.Finished, c.took, actNow)
			}
			if m.ran[0] != "systemctl start --no-block upkeep-os@all.service" || m.ran[1] != "systemctl show -p ActiveState -p Job -p Result -p ExecMainStatus upkeep-os@all.service" {
				t.Errorf("ran %v", m.ran[:2])
			}
		})
	}
}

// The whole round: the hub hands out an action, the agent runs it and sends the result.
func TestActorPoll(t *testing.T) {
	a, _, key := newTestActor(t, ActionsConfig{Units: []string{"caddy.service"}})
	tokenFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenFile, []byte("web1-token-0123456789\n"), 0o600)
	a.tokenFile = tokenFile

	var mu sync.Mutex
	handed := false
	var result action.Result
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer web1-token-0123456789" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/actions":
			if handed {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			handed = true
			json.NewEncoder(w).Encode(map[string]action.Signed{"action": signed(t, key, action.Action{ID: "abc", Kind: action.RestartUnit, Target: "caddy.service"})})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/actions/abc/result":
			body, _ := io.ReadAll(r.Body)
			json.Unmarshal(body, &result)
			io.WriteString(w, `{"status":"stored"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer hub.Close()
	a.base, a.client = hub.URL, hub.Client()

	if _, err := a.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if result.Status != action.StatusDone || result.Message != "caddy.service is active" {
		t.Errorf("result %+v", result)
	}
	mu.Unlock()
	if wait, err := a.poll(context.Background()); err != nil || wait != 0 {
		t.Errorf("nothing to do: %s, %v", wait, err)
	}
}

// fakeHub hands out the actions in queue and takes results. A status in polls or posts is what
// it answers instead, to an agent that asks for work or sends a result.
type fakeHub struct {
	mu           sync.Mutex
	queue        []action.Signed
	polls, posts int
	asked        int             // how often it was asked for work
	results      []action.Result // what it took
	url          string
}

func newFakeHub(t *testing.T, a *actor, queue ...action.Signed) *fakeHub {
	t.Helper()
	h := &fakeHub{queue: queue}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && h.posts != 0:
			w.WriteHeader(h.posts)
		case r.Method == http.MethodPost:
			var got action.Result
			json.NewDecoder(r.Body).Decode(&got)
			h.results = append(h.results, got)
		case h.polls != 0:
			w.WriteHeader(h.polls)
		case len(h.queue) == 0:
			h.asked++
			w.WriteHeader(http.StatusNoContent)
		default:
			h.asked++
			json.NewEncoder(w).Encode(map[string]action.Signed{"action": h.queue[0]})
			h.queue = h.queue[1:]
		}
	}))
	t.Cleanup(srv.Close)
	a.tokenFile = filepath.Join(t.TempDir(), "token")
	os.WriteFile(a.tokenFile, []byte("web1-token-0123456789\n"), 0o600)
	a.base, a.client, h.url = srv.URL, srv.Client(), srv.URL
	return h
}

// said returns what the hub took so far and how often it was asked for work, and forgets both.
func (h *fakeHub) said() ([]action.Result, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	results, asked := h.results, h.asked
	h.results, h.asked = nil, 0
	return results, asked
}

func (h *fakeHub) answer(polls, posts int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.polls, h.posts = polls, posts
}

// One refusal or two can be a hub that is being deployed. An action waits five minutes, so the
// agent must not stay away for as long.
func TestActorPollRefused(t *testing.T) {
	a, _, _ := newTestActor(t, ActionsConfig{})
	hub := newFakeHub(t, a)
	for i, c := range []struct {
		answer int
		wait   time.Duration
	}{
		{http.StatusUnauthorized, 0}, {http.StatusNotFound, 0}, {http.StatusForbidden, offPoll}, {http.StatusNotFound, offPoll},
		{0, 0}, // it has nothing to do
		{http.StatusNotFound, 0}, {http.StatusNotFound, 0}, {http.StatusBadGateway, 0},
		{http.StatusNotFound, 0}, {http.StatusNotFound, 0}, {http.StatusNotFound, offPoll},
	} {
		hub.answer(c.answer, 0)
		if wait, err := a.poll(context.Background()); wait != c.wait || (err == nil) != (c.answer == 0) {
			t.Errorf("%d: after %d the agent waits %s (%v), want %s", i, c.answer, wait, err, c.wait)
		}
	}
}

// An agent that is stopped during an update says nothing. Its next start watches the update
// further and reports it, and does not start it again.
func TestActorStoppedDuringUpdate(t *testing.T) {
	a, m, key := newTestActor(t, ActionsConfig{OS: "all"})
	hub := newFakeHub(t, a, signed(t, key, action.Action{Kind: action.OSUpgrade}))
	ctx, stop := context.WithCancel(context.Background())
	sleep := a.sleep
	a.sleep = func(ctx context.Context, d time.Duration) bool {
		if m.clock.Sub(actNow) >= time.Minute {
			stop()
		}
		return sleep(ctx, d)
	}
	m.shows = []string{unitWorking}
	a.poll(ctx)
	if results, _ := hub.said(); len(results) != 0 {
		t.Fatalf("a result while the update runs: %+v", results)
	}
	if fi, err := os.Stat(a.openPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the open action's file: %v, %v", fi, err)
	}

	m.clock = actNow.Add(20 * time.Minute)
	m.ran, m.shows = nil, []string{"", unitWorking, unitGone}
	m.files[osupdate.LogFile("all")] = "upkeep: finished\n"
	m.written[osupdate.LogFile("all")] = actNow.Add(10 * time.Minute)
	b := startedAgain(a)
	b.sleep = sleep
	if _, err := b.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	results, asked := hub.said()
	if len(results) != 1 || results[0].Status != action.StatusDone || !results[0].Started.Equal(actNow) || asked != 1 {
		t.Errorf("asked %d times for work, and after %+v", asked, results)
	}
	if ran := strings.Join(m.ran, "|"); strings.Contains(ran, "start") || len(m.ran) != 3 {
		t.Errorf("the next start ran %s", ran)
	}
	if again := startedAgain(b); again.open != nil {
		t.Errorf("still open: %+v", again.open)
	}

	// An agent that comes back later than an update is watched for asks how it ended first.
	m.clock = actNow.Add(5 * time.Hour)
	b.keep(&openAction{Action: action.Action{ID: "late", Kind: action.OSUpgrade}, Started: actNow})
	b = startedAgain(b)
	if _, err := b.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if results, _ := hub.said(); len(results) != 1 || results[0].Status != action.StatusDone {
		t.Errorf("hours later: %+v", results)
	}
}

// Nobody knows how a restart ended that the agent was stopped during.
func TestActorStoppedDuringRestart(t *testing.T) {
	a, m, key := newTestActor(t, ActionsConfig{Units: []string{"caddy.service"}})
	hub := newFakeHub(t, a, signed(t, key, action.Action{Kind: action.RestartUnit, Target: "caddy.service"}))
	ctx, stop := context.WithCancel(context.Background())
	a.command = func(context.Context, []string, string, ...string) ([]byte, error) {
		stop()
		return nil, errors.New("signal: killed")
	}
	a.poll(ctx)
	if results, _ := hub.said(); len(results) != 0 {
		t.Fatalf("a result from an agent that is being stopped: %+v", results)
	}
	b := startedAgain(a)
	b.command = m.command
	if _, err := b.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	results, asked := hub.said()
	if len(results) != 1 || results[0].Status != action.StatusFailed || !strings.Contains(results[0].Message, "the agent was stopped while it ran") || asked != 1 {
		t.Errorf("asked %d times for work, and after %+v", asked, results)
	}
	if len(m.ran) != 0 {
		t.Errorf("the next start ran %v", m.ran)
	}
}

// A result is kept while the hub may still take it, and the agent asks for no more work.
func TestActorKeepsResults(t *testing.T) {
	const gone = -1 // nobody listens
	const round = 10*time.Minute + 15*time.Second
	for _, c := range []struct {
		answer int
		kept   bool
		took   time.Duration // before the agent gave up for now, or for good
	}{
		{gone, true, round}, {http.StatusInternalServerError, true, round}, {http.StatusServiceUnavailable, true, round}, {http.StatusTooManyRequests, true, round},
		{http.StatusUnauthorized, false, round}, {http.StatusForbidden, false, round}, {http.StatusNotFound, false, round}, {http.StatusFound, false, round},
		{http.StatusConflict, false, 0}, {http.StatusBadRequest, false, 0}, {http.StatusRequestEntityTooLarge, false, 0},
	} {
		for _, stateDir := range []bool{true, false} {
			a, m, key := newTestActor(t, ActionsConfig{Units: []string{"caddy.service"}})
			next := startedAgain
			if !stateDir {
				a.openPath = ""
				next = func(a *actor) *actor { return a } // remembered by the agent alone
			}
			hub := newFakeHub(t, a, signed(t, key, action.Action{Kind: action.RestartUnit, Target: "caddy.service"}))
			hub.answer(0, max(c.answer, 0))
			if c.answer == gone {
				// Away as soon as the action was handed out.
				command := a.command
				a.command = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
					a.base = "http://127.0.0.1:1"
					return command(ctx, env, name, args...)
				}
			}
			if _, err := a.poll(context.Background()); err == nil {
				t.Fatalf("%d: a result that was not taken is no error", c.answer)
			}
			if took := m.clock.Sub(actNow); took != c.took {
				t.Errorf("%d: tried for %s, want %s", c.answer, took, c.took)
			}
			a = next(a)
			if (a.open != nil) != c.kept {
				t.Errorf("%d (state directory: %v): kept %v, want %v", c.answer, stateDir, a.open != nil, c.kept)
				continue
			}
			if _, asked := hub.said(); asked != 1 {
				t.Errorf("%d: asked for work %d times", c.answer, asked)
			}
			if c.kept {
				if _, err := a.poll(context.Background()); err == nil {
					t.Errorf("%d: the second time is no error", c.answer)
				}
				if _, asked := hub.said(); asked != 0 {
					t.Errorf("%d: asked for more work while a result waits", c.answer)
				}
			}
			a.base = hub.url
			hub.answer(0, 0)
			if _, err := a.poll(context.Background()); err != nil {
				t.Errorf("%d: the hub is back: %v", c.answer, err)
			}
			results, asked := hub.said()
			if asked != 1 || (len(results) == 1) != c.kept || c.kept && results[0].Message != "caddy.service is active" {
				t.Errorf("%d: asked %d times for work, and after %+v", c.answer, asked, results)
			}
			if a.open != nil || next(a).open != nil {
				t.Errorf("%d: still open", c.answer)
			}
		}
	}
}

// A proxy can refuse a result while the hub is being deployed. An agent that is stopped in that
// time sends it after its next start, and then it is time for a report.
func TestActorStoppedWhileRefused(t *testing.T) {
	a, _, key := newTestActor(t, ActionsConfig{Units: []string{"caddy.service"}})
	a.ended = make(chan struct{}, 1)
	hub := newFakeHub(t, a, signed(t, key, action.Action{Kind: action.RestartUnit, Target: "caddy.service"}))
	hub.answer(0, http.StatusNotFound)
	ctx, stop := context.WithCancel(context.Background())
	a.sleep = func(context.Context, time.Duration) bool { stop(); return false }
	a.poll(ctx)
	if len(a.ended) != 0 {
		t.Error("the hub has no result yet")
	}
	hub.answer(0, 0)
	a = startedAgain(a)
	a.poll(context.Background())
	if results, _ := hub.said(); len(results) != 1 || results[0].Status != action.StatusDone || len(a.ended) != 1 {
		t.Errorf("got %+v, and told %d times", results, len(a.ended))
	}
}

// What was refused has a result too, and one that the hub waits for.
func TestActorKeepsRefusals(t *testing.T) {
	a, _, key := newTestActor(t, ActionsConfig{})
	hub := newFakeHub(t, a, signed(t, key, action.Action{Kind: action.Reboot}))
	hub.answer(0, http.StatusBadGateway)
	a.poll(context.Background())
	hub.answer(0, 0)
	a = startedAgain(a)
	a.poll(context.Background())
	if results, _ := hub.said(); len(results) != 1 || results[0].Status != action.StatusRefused {
		t.Errorf("got %+v", results)
	}
}

func TestActorDropsOpenAction(t *testing.T) {
	a, m, _ := newTestActor(t, ActionsConfig{})
	hub := newFakeHub(t, a)
	hub.answer(0, http.StatusBadGateway)
	a.keep(&openAction{Action: action.Action{ID: "abc"}, Started: actNow, Result: action.Result{Status: action.StatusDone}})
	m.clock = actNow.Add(23 * time.Hour)
	if a.poll(context.Background()); a.open == nil {
		t.Error("given up within a day")
	}
	m.clock = actNow.Add(25 * time.Hour)
	if _, err := a.poll(context.Background()); err != nil || a.open != nil || startedAgain(a).open != nil {
		t.Errorf("after a day: %v, %+v", err, a.open)
	}

	for _, damaged := range []string{"", "{\"action\":", "{}", "[]"} {
		os.WriteFile(a.openPath, []byte(damaged), 0o600)
		var log []string
		a.logf = func(format string, args ...any) { log = append(log, fmt.Sprintf(format, args...)) }
		b := startedAgain(a)
		if b.open != nil || len(log) != 1 || !strings.Contains(log[0], "action-open.json cannot be read and is dropped") {
			t.Errorf("%q: %+v, log %v", damaged, b.open, log)
		}
		if _, err := os.Stat(a.openPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: the file is still there: %v", damaged, err)
		}
		if _, err := b.poll(context.Background()); err != nil {
			t.Errorf("%q: %v", damaged, err)
		}
	}
}

func TestPolkitRule(t *testing.T) {
	cfg := ActionsConfig{Units: []string{"caddy.service"}, Containers: []string{"wg-easy", "gone"}, OS: "all", Reboot: true, RebootUnit: "homelab-reboot.service"}
	find := func(_ context.Context, _ []string, name string) (containers.Found, error) {
		if name == "wg-easy" {
			return containers.Found{Labels: map[string]string{containers.UnitLabel: "wg-easy.service"}}, nil
		}
		return containers.Found{}, errors.New("no such container")
	}
	rule, notes := polkitRule(context.Background(), cfg, "upkeep", nil, find)
	for _, want := range []string{
		`subject.user !== "upkeep"`,
		`"restart": ["caddy.service", "wg-easy.service"]`,
		`"start": ["homelab-reboot.service", "upkeep-os@all.service", "upkeep-os@security.service"]`,
	} {
		if !strings.Contains(rule, want) {
			t.Errorf("the rule lacks %s:\n%s", want, rule)
		}
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "gone") {
		t.Errorf("notes %v", notes)
	}
}

func TestActionsConfigCheck(t *testing.T) {
	_, pub := action.NewKey()
	for _, c := range []struct {
		cfg ActionsConfig
		ok  bool
	}{
		{ActionsConfig{Keys: []string{pub}}, true},
		{ActionsConfig{}, false},
		{ActionsConfig{Keys: []string{"ed25519:short"}}, false},
		{ActionsConfig{Keys: []string{pub}, Units: []string{"caddy"}}, false},
		{ActionsConfig{Keys: []string{pub}, OS: "everything"}, false},
		{ActionsConfig{Keys: []string{pub}, Poll: Duration{time.Second}}, false},
	} {
		if err := c.cfg.check(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.cfg, err)
		}
	}
}
