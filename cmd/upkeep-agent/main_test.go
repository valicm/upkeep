package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestNoServer keeps upkeep-agent small: nothing that only the server needs may be linked in.
// An import from the agent's packages into one of these would double its size unnoticed.
func TestNoServer(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	forbidden := []string{
		"github.com/valicm/upkeep/internal/server",
		"github.com/valicm/upkeep/internal/web",
		"github.com/valicm/upkeep/internal/store",
		"github.com/valicm/upkeep/internal/registry",
		"github.com/valicm/upkeep/internal/notify",
		"github.com/valicm/upkeep/internal/auth",
		"github.com/valicm/upkeep/internal/demo",
		"modernc.org/sqlite",
		"rsc.io/qr",
		"golang.org/x/crypto",
	}
	for _, dep := range strings.Fields(string(out)) {
		for _, f := range forbidden {
			if dep == f || strings.HasPrefix(dep, f+"/") {
				t.Errorf("upkeep-agent links %s, which only the server needs", dep)
			}
		}
	}
}
