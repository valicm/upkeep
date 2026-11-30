// Package osupdate is "upkeep os-update security|all": one run of the machine's package
// manager, installing what an action from the dashboard asked for. It runs as root, in
// upkeep-os@.service, never in the agent: the agent only starts that unit, which a polkit rule
// lets it do. Everything it prints goes to the unit's log, which the agent sends back as the
// action's output.
package osupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// step is one command of a run.
type step struct {
	name string
	args []string
}

func (s step) String() string { return strings.Join(append([]string{s.name}, s.args...), " ") }

// keepConfig keeps dpkg from asking about a configuration file that was changed: the
// administrator's version stays. A question nobody answers would hang the run for good, and
// the distribution's version could undo hardening, of sshd above all.
var keepConfig = []string{"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

// waitForLock lets apt wait for the machine's own nightly run to finish rather than fail at
// once, as it does when another apt holds the lock.
var waitForLock = []string{"-o", "DPkg::Lock::Timeout=600"}

// plan says what a mode runs with the package manager found. look tells whether a program is
// installed.
func plan(mode string, look func(string) bool) ([]step, error) {
	if mode != "security" && mode != "all" {
		return nil, fmt.Errorf("the mode is \"security\" or \"all\", not %q", mode)
	}
	switch {
	case look("apt-get"):
		update := step{"apt-get", append(append([]string{}, waitForLock...), "update")}
		if mode == "security" {
			// unattended-upgrade installs what its settings name, which is the security
			// origin unless somebody changed them; apt-get alone cannot pick by origin.
			if !look("unattended-upgrade") {
				return nil, errors.New("security updates alone need unattended-upgrades (apt-get install unattended-upgrades); \"all\" works without it")
			}
			return []step{update, {"unattended-upgrade", []string{"-v"}}}, nil
		}
		return []step{update, {"apt-get", append(append(append([]string{"-y"}, waitForLock...), keepConfig...), "dist-upgrade")}}, nil
	case look("dnf"):
		if mode == "security" {
			return []step{{"dnf", []string{"-y", "upgrade", "--refresh", "--security"}}}, nil
		}
		return []step{{"dnf", []string{"-y", "upgrade", "--refresh"}}}, nil
	}
	return nil, errors.New("neither apt-get nor dnf is installed: this machine's updates cannot be installed from the dashboard")
}

// Main runs "upkeep os-update <mode>".
func Main(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: upkeep os-update security|all (run by upkeep-os@.service, as root)")
	}
	if os.Geteuid() != 0 {
		return errors.New("os-update installs packages and must run as root, in upkeep-os@.service")
	}
	look := func(name string) bool { _, err := exec.LookPath(name); return err == nil }
	steps, err := plan(args[0], look)
	if err != nil {
		return err
	}
	return run(context.Background(), steps, os.Stdout)
}

func run(ctx context.Context, steps []step, out io.Writer) error {
	for _, s := range steps {
		fmt.Fprintf(out, "$ %s\n", s)
		cmd := exec.CommandContext(ctx, s.name, s.args...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "LC_ALL=C.UTF-8")
		cmd.Stdout, cmd.Stderr = out, out
		cmd.Stdin = nil
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	if _, err := os.Stat("/run/reboot-required"); err == nil {
		fmt.Fprintln(out, "A reboot is waiting for these updates.")
	}
	return nil
}
