// upkeep-agent: upkeep without the server, for the machines that only report. It is half
// the size of the whole binary: no SQLite, no dashboard, no registry or mail code.
//
// It is installed as /usr/local/bin/upkeep, like the whole binary, so the units, the
// OPNsense rc script and the Home Assistant app run it the same way either way, and a machine
// changes from one to the other by replacing the file. TestNoServer keeps the server out.
package main

import (
	"fmt"
	"os"
	// The time zones travel inside the binary: a minimal container, a Home Assistant app and
	// a firewall need not have them, and a firewall's check time does.
	_ "time/tzdata"

	"github.com/valicm/upkeep/internal/agent"
	"github.com/valicm/upkeep/internal/osupdate"
	"github.com/valicm/upkeep/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "agent":
		err = agent.Main(os.Args[2:])
	case "os-update":
		err = osupdate.Main(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println(version.String())
	case "server":
		fmt.Fprintln(os.Stderr, "upkeep: this is upkeep-agent, which has no server: the server is in the upkeep binary")
		os.Exit(2)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "upkeep:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage (upkeep-agent: the agent only; the server is in the upkeep binary):
  upkeep agent   [flags]   report this machine's pending updates and backups to a server
  upkeep os-update security|all   install updates; run by upkeep-os@.service as root
  upkeep version`)
}
