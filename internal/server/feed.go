package server

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/valicm/upkeep/internal/model"
	"github.com/valicm/upkeep/internal/report"
)

// The MorphGate feed: the systems of the map as hosts that MorphGate, an SSH client, keeps in
// its vaults. The format is MorphGate's feed, version 1
// (https://morphgate.com/docs/cloud-sources#feeds). Every member of a MorphGate vault holds
// the feed's token, so it has a token of its own that opens nothing else.
//
// Host keys go into the feed only for a system with a token of its own ([tokens]). MorphGate
// trusts a host key from the feed without asking, and the shared token can report under any
// name that has no token of its own: the keys in such a report may be anyone's. The other
// systems go in without keys, and MorphGate asks on the first connection, as it does for any
// host. A report kept from before the system got its token counts until the system's next
// report replaces it.

// feedOptions is what [morphgate] adds to what the agents report.
type feedOptions struct {
	Name  string // what the source is called when it is added without a name
	User  string // the user every host is signed in to as
	Group string // the group new hosts go in; none when empty
}

// The feed as MorphGate reads it. Field names and rules are MorphGate's.
type feedJSON struct {
	Version  int            `json:"version"`
	Name     string         `json:"name,omitempty"`
	Hosts    []feedHostJSON `json:"hosts"`
	Snippets []struct{}     `json:"snippets"`
}

type feedHostJSON struct {
	ID       string `json:"id"` // what a refresh matches on: it must not change while the host stays
	Label    string `json:"label"`
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Group    string `json:"group,omitempty"`
	// HostKeys decide the server's key when MorphGate connects, instead of trusting the first
	// one it is shown. None: MorphGate asks on the first connection, as usual. Only for a
	// system with a token of its own.
	HostKeys []string `json:"host_keys,omitempty"`
}

// Limits of the format.
const (
	feedMaxID    = 200
	feedMaxLabel = 200
	feedMaxHosts = 5000
)

// morphgate serves the feed. It is off (404) without [morphgate], and opens with the feed's
// own token only: not with the agents' token, which can also report.
func (a *api) morphgate(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r, http.MethodGet) {
		return
	}
	if a.feedToken == nil {
		refuse(w, http.StatusNotFound, "the MorphGate feed is off: [morphgate] in server.toml switches it on")
		return
	}
	if token, ok := bearerToken(r); !ok || !a.feedToken.matches(token) {
		a.unauthorized(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	systems, err := a.store.Systems(ctx)
	if err != nil {
		a.log.Error("feed not read", "error", err)
		refuse(w, http.StatusInternalServerError, "the systems could not be read")
		return
	}
	respond(w, http.StatusOK, buildFeed(systems, a.feed, a.hasOwnToken))
}

// hasOwnToken reports whether name has a token of its own in [tokens]. The shared token
// cannot report such a name, so what its report says came from that system.
func (a *api) hasOwnToken(name string) bool {
	_, ok := a.systemTokens[name]
	return ok
}

// buildFeed lists one host for every port an SSH server listens on, at the address the map
// shows for the system. A system with several ports gets one host per port: the lowest port
// is named after the system, the others "<name> (port <port>)", with the ids "<name>" and
// "<name>:<port>". A system that reports no address or no SSH port is left out, and so is
// one the server polls: it reports neither. The host keys its agent read go with each of
// its hosts when ownToken says the system has a token of its own, and no keys otherwise.
func buildFeed(systems []model.SystemState, o feedOptions, ownToken func(name string) bool) feedJSON {
	out := feedJSON{Version: 1, Name: o.Name, Hosts: []feedHostJSON{}, Snippets: []struct{}{}}
	sorted := slices.Clone(systems)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Report.System.Name < sorted[j].Report.System.Name })
	taken := map[string]bool{}
	for _, s := range sorted {
		name := s.Report.System.Name
		address := reachAddress(s.Report.System.Network)
		if address == "" || !feedHostname(address) {
			continue
		}
		base := feedID(name)
		var keys []string
		if ownToken(name) {
			keys = feedHostKeys(s.Report.System.Network)
		}
		for i, port := range sshPorts(s.Report.System.Network) {
			id, label := base, name
			if i > 0 {
				id = base + ":" + strconv.Itoa(port)
				label = name + " (port " + strconv.Itoa(port) + ")"
			}
			// Two names may become one id once the characters the format refuses are
			// replaced: the first keeps it, rather than two hosts fighting over one.
			if taken[id] || len(out.Hosts) == feedMaxHosts {
				continue
			}
			taken[id] = true
			out.Hosts = append(out.Hosts, feedHostJSON{
				ID: id, Label: feedLabel(label), Hostname: address, Port: port, User: o.User, Group: o.Group,
				HostKeys: keys,
			})
		}
	}
	return out
}

// feedHostKeys is the system's host keys as MorphGate takes them. The agent checked them
// already; they are checked again because MorphGate skips a host with one it cannot read,
// and a report says what its sender wants.
func feedHostKeys(nw *report.Network) []string {
	if nw == nil {
		return nil
	}
	var out []string
	for _, line := range nw.HostKeys {
		if key, ok := report.HostKey(line); ok && !slices.Contains(out, key) && len(out) < report.MaxHostKeys {
			out = append(out, key)
		}
	}
	return out
}

// reachAddress is the address the map shows first: the one the system reaches the server
// from, else its first.
func reachAddress(nw *report.Network) string {
	if nw == nil {
		return ""
	}
	if nw.Primary != "" {
		return nw.Primary
	}
	if len(nw.Addresses) > 0 {
		return nw.Addresses[0].IP
	}
	return ""
}

// sshPorts is where the system's SSH server listens, lowest first, each port once.
func sshPorts(nw *report.Network) []int {
	if nw == nil {
		return nil
	}
	var ports []int
	for _, p := range nw.SSHPorts {
		if p >= 1 && p <= 65535 && !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	return ports
}

// feedID makes a system name into an id the format takes: every character outside
// A-Z a-z 0-9 . _ : / @ - becomes "-". A system name is at most 100 bytes.
func feedID(name string) string {
	id := strings.Map(func(r rune) rune {
		switch {
		case r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'):
			return r
		case strings.ContainsRune("._:/@-", r):
			return r
		}
		return '-'
	}, name)
	return id[:min(len(id), feedMaxID)]
}

// feedLabel drops the control characters the format refuses in a label.
func feedLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > feedMaxLabel {
		s = string(r[:feedMaxLabel])
	}
	return s
}

// feedHostname reports whether MorphGate takes the address as a host name: no white space or
// control characters, no leading "-", at most 255 bytes. An agent's address always is one;
// this keeps a report that says otherwise from making MorphGate skip the host.
func feedHostname(s string) bool {
	if s == "" || len(s) > 255 || strings.HasPrefix(s, "-") {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}
