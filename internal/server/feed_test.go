package server

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/valicm/upkeep/internal/model"
	"github.com/valicm/upkeep/internal/report"
	"github.com/valicm/upkeep/internal/store"
)

func feedAPI(t *testing.T, systems ...report.System) *api {
	t.Helper()
	mem := store.NewMemory()
	for _, s := range systems {
		rep := report.Report{Schema: 1, System: s}
		if err := mem.SaveReport(context.Background(), &rep, testNow); err != nil {
			t.Fatal(err)
		}
	}
	a := testAPI(mem)
	h := hashSecret(feedToken)
	a.feedToken, a.feed = &h, feedOptions{Name: "Homelab", User: "admin", Group: "Homelab"}
	return a
}

func TestFeedEndpoint(t *testing.T) {
	server := report.System{Name: "server", Source: "agent", Network: &report.Network{Primary: "10.10.10.5", SSHPorts: []int{22}}}
	tests := []struct {
		name   string
		method string // GET unless set
		auth   string // the Authorization header; none when empty
		off    bool   // no [morphgate]
		broken bool   // the store fails
		status int
		says   string // part of the body
	}{
		{name: "the feed's token", auth: "Bearer " + feedToken, status: http.StatusOK, says: `"hostname":"10.10.10.5"`},
		{name: "the scheme in other letters", auth: "bearer " + feedToken, status: http.StatusOK},
		{name: "no token", status: http.StatusUnauthorized, says: "a valid token is needed"},
		{name: "a wrong token", auth: "Bearer " + strings.Repeat("0", 32), status: http.StatusUnauthorized},
		// The agents' token can report: it is not what the members of a vault hold.
		{name: "the agents' token", auth: "Bearer " + sharedToken, status: http.StatusUnauthorized},
		{name: "a system's token", auth: "Bearer " + piToken, status: http.StatusUnauthorized},
		{name: "the dashboard's basic auth", auth: "Basic dmFsZW50aW5vOnRham5h", status: http.StatusUnauthorized},
		{name: "another method", method: http.MethodPost, auth: "Bearer " + feedToken, status: http.StatusMethodNotAllowed},
		{name: "the feed is off", off: true, auth: "Bearer " + feedToken, status: http.StatusNotFound, says: "[morphgate]"},
		{name: "the store fails", broken: true, auth: "Bearer " + feedToken, status: http.StatusInternalServerError, says: "could not be read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := feedAPI(t, server)
			if tt.off {
				a.feedToken = nil
			}
			if tt.broken {
				a.store = brokenStore{}
			}
			method := tt.method
			if method == "" {
				method = http.MethodGet
			}
			req := httptest.NewRequest(method, "/api/v1/morphgate", nil)
			if tt.auth != "" {
				req.Header.Set("Authorization", tt.auth)
			}
			rec := httptest.NewRecorder()
			a.handler().ServeHTTP(rec, req)
			if rec.Code != tt.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tt.status, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), tt.says) {
				t.Errorf("the body does not say %q: %s", tt.says, rec.Body)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Error("the answer may be kept")
			}
		})
	}
}

// The document as MorphGate reads it: version 1, the hosts with every field it needs, and a
// list of snippets even when there are none.
func TestFeedDocument(t *testing.T) {
	a := feedAPI(t, report.System{Name: "server", Source: "agent", Network: &report.Network{Primary: "10.10.10.5", SSHPorts: []int{22}}})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/morphgate", nil)
	req.Header.Set("Authorization", "Bearer "+feedToken)
	rec := httptest.NewRecorder()
	a.handler().ServeHTTP(rec, req)
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	want := `{"hosts":[{"group":"Homelab","hostname":"10.10.10.5","id":"server","label":"server","port":22,"user":"admin"}],"name":"Homelab","snippets":[],"version":1}`
	if got, _ := json.Marshal(doc); string(got) != want {
		t.Errorf("feed:\n got %s\nwant %s", got, want)
	}
}

func TestBuildFeed(t *testing.T) {
	sys := func(name string, nw *report.Network) model.SystemState {
		return model.SystemState{Report: report.Report{System: report.System{Name: name, Network: nw}}}
	}
	systems := []model.SystemState{
		// Several ports, one of them twice: the lowest is the system, the others are apart.
		sys("server", &report.Network{Primary: "10.10.10.5", SSHPorts: []int{2222, 22, 22}}),
		// No primary address: the first one, as the map shows it.
		sys("pi.lan", &report.Network{Addresses: []report.Address{{Interface: "eth0", IP: "192.168.1.9", Prefix: 24}, {Interface: "wlan0", IP: "192.168.1.10", Prefix: 24}}, SSHPorts: []int{22}}),
		// Characters the format refuses in an id; two names that become one id.
		sys("media box", &report.Network{Primary: "10.10.10.7", SSHPorts: []int{22}}),
		sys("media-box", &report.Network{Primary: "10.10.10.8", SSHPorts: []int{22}}),
		sys("tab\tname", &report.Network{Primary: "fd00::9", SSHPorts: []int{22}}),
		// Left out: nothing listens, no address, no network at all (a polled appliance), and
		// an address MorphGate would not take.
		sys("no-ssh", &report.Network{Primary: "10.10.10.6"}),
		sys("no-address", &report.Network{SSHPorts: []int{22}}),
		sys("opnsense01", nil),
		sys("odd", &report.Network{Primary: "-oProxyCommand=x", SSHPorts: []int{22}}),
		sys("bad-port", &report.Network{Primary: "10.10.10.11", SSHPorts: []int{0, 70000}}),
	}
	feed := buildFeed(systems, feedOptions{Name: "upkeep", User: "admin"}, func(string) bool { return false })
	var got []string
	for _, h := range feed.Hosts {
		if h.User != "admin" || h.Group != "" {
			t.Errorf("host %s: user %q, group %q", h.ID, h.User, h.Group)
		}
		got = append(got, h.ID+" "+h.Label+" "+h.Hostname+" "+strconv.Itoa(h.Port))
	}
	want := []string{
		"media-box media box 10.10.10.7 22",
		"pi.lan pi.lan 192.168.1.9 22",
		"server server 10.10.10.5 22",
		"server:2222 server (port 2222) 10.10.10.5 2222",
		"tab-name tabname fd00::9 22",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("hosts:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if feed.Version != 1 || feed.Name != "upkeep" || feed.Snippets == nil {
		t.Errorf("feed: %+v", feed)
	}
	// Nobody has reported yet: an empty list, never null, which MorphGate would refuse.
	if empty := buildFeed(nil, feedOptions{User: "admin"}, func(string) bool { return false }); empty.Hosts == nil {
		t.Error("no hosts is null")
	}
}

// testHostKey is an ed25519 public key as the feed lists it: "<type> <base64>".
func testHostKey() string {
	kind := "ssh-ed25519"
	blob := binary.BigEndian.AppendUint32(nil, uint32(len(kind)))
	blob = append(append(blob, kind...), make([]byte, 32)...)
	return kind + " " + base64.StdEncoding.EncodeToString(blob)
}

// A system's host keys go with every host of it, checked again and without their comments:
// MorphGate skips a host with a key it cannot read, so one such key must not cost the host.
// Only a system with a token of its own gets them: the shared token can report any other
// name, and MorphGate trusts a key from the feed without asking.
func TestFeedHostKeys(t *testing.T) {
	key := testHostKey()
	systems := []model.SystemState{
		{Report: report.Report{System: report.System{Name: "server", Network: &report.Network{
			Primary: "10.10.10.5", SSHPorts: []int{22, 2222},
			HostKeys: []string{key + " root@server", key, "ssh-ed25519 $(id)", "ssh-dss AAAA"},
		}}}},
		{Report: report.Report{System: report.System{Name: "old-agent", Network: &report.Network{
			Primary: "10.10.10.6", SSHPorts: []int{22},
		}}}},
		{Report: report.Report{System: report.System{Name: "shared", Network: &report.Network{
			Primary: "10.10.10.7", SSHPorts: []int{22}, HostKeys: []string{key},
		}}}},
	}
	own := func(name string) bool { return name == "server" || name == "old-agent" }
	feed := buildFeed(systems, feedOptions{User: "admin"}, own)
	if len(feed.Hosts) != 4 {
		t.Fatalf("hosts: %+v", feed.Hosts)
	}
	for _, h := range feed.Hosts[1:3] { // server, server:2222
		if len(h.HostKeys) != 1 || h.HostKeys[0] != key {
			t.Errorf("%s: host keys %q, want [%q]", h.ID, h.HostKeys, key)
		}
	}
	// An agent that reads no keys (an older one, or no readable key) gives none, and so does
	// a system without a token of its own: the field is left out, and MorphGate asks on the
	// first connection.
	for _, h := range []feedHostJSON{feed.Hosts[0], feed.Hosts[3]} {
		if h.HostKeys != nil {
			t.Errorf("%s: host keys %q, want none", h.ID, h.HostKeys)
		}
		if b, _ := json.Marshal(h); strings.Contains(string(b), "host_keys") {
			t.Errorf("%s: no keys still has the field: %s", h.ID, b)
		}
	}
	if feed.Hosts[0].ID != "old-agent" || feed.Hosts[3].ID != "shared" {
		t.Errorf("hosts in another order: %+v", feed.Hosts)
	}
}

// Through the endpoint: [tokens] decides which systems' keys are in the feed. "pi" has a
// token of its own in testAPI, "server" reports with the shared one.
func TestFeedEndpointHostKeys(t *testing.T) {
	key := testHostKey()
	a := feedAPI(t,
		report.System{Name: "pi", Source: "agent", Network: &report.Network{Primary: "10.10.10.19", SSHPorts: []int{22}, HostKeys: []string{key}}},
		report.System{Name: "server", Source: "agent", Network: &report.Network{Primary: "10.10.10.5", SSHPorts: []int{22}, HostKeys: []string{key}}},
	)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/morphgate", nil)
	req.Header.Set("Authorization", "Bearer "+feedToken)
	rec := httptest.NewRecorder()
	a.handler().ServeHTTP(rec, req)
	var doc feedJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	keys := map[string][]string{}
	for _, h := range doc.Hosts {
		keys[h.ID] = h.HostKeys
	}
	if len(doc.Hosts) != 2 || len(keys["pi"]) != 1 || keys["pi"][0] != key || keys["server"] != nil {
		t.Errorf("host keys by host: %q", keys)
	}
}
