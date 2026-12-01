package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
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

// fakeMachine records the commands an actor runs and answers them.
type fakeMachine struct {
	mu       sync.Mutex
	ran      []string
	fail     map[string]error // by command line
	active   string           // what "systemctl is-active" prints
	found    map[string]containers.Found
	restarts []string
	pulls    []string
	files    map[string]string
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
	m := &fakeMachine{active: "active", fail: map[string]error{}, found: map[string]containers.Found{}, files: map[string]string{}}
	a := &actor{
		name: "web1", cfg: cfg, keys: cfg.publicKeys(), sockets: []string{"/run/test.sock"}, seen: openSeen(t.TempDir()),
		now: func() time.Time { return actNow }, logf: t.Logf, sleep: func(context.Context, time.Duration) bool { return true },
		command: m.command,
		readFile: func(p string) ([]byte, error) {
			if s, ok := m.files[p]; ok {
				return []byte(s), nil
			}
			return nil, os.ErrNotExist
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
	return a, m, key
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
		{"a reboot not allowed", signed(t, key, action.Action{Kind: action.Reboot}), "does not allow"},
	} {
		id, r := a.handle(ctx, c.s)
		if r.Status != action.StatusRefused || !strings.Contains(r.Message, c.why) || id == "" {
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
	m.files[osupdate.LogFile("all")] = "Setting up openssl (3.5.4)\n"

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
	if r := run(action.OSUpgrade, ""); r.Status != action.StatusDone || last() != "systemctl start upkeep-os@all.service" || !strings.Contains(r.Output, "openssl") {
		t.Errorf("os upgrade: %+v, last %q", r, last())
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
	m.fail["systemctl start upkeep-os@security.service"] = errors.New("exit status 100")
	_, r = a.handle(ctx, signed(t, key, action.Action{ID: "sec", Kind: action.OSSecurity}))
	if r.Status != action.StatusFailed || !strings.Contains(r.Message, "upkeep-os@security.service failed") {
		t.Errorf("a failed update: %+v", r)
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
	a.base = hub.URL + "/nowhere"
	if wait, err := a.poll(context.Background()); err == nil || wait != offPoll {
		t.Errorf("a hub with actions off: %s, %v", wait, err)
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
