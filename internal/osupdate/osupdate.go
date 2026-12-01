// Package osupdate is "upkeep os-update security|all": one run of the machine's package
// manager, installing what an action from the dashboard asked for. It runs as root, in
// upkeep-os@.service, never in the agent: the agent only starts that unit, which a polkit rule
// lets it do. Everything it prints goes to LogFile(mode), which the agent sends back as the
// action's output, and to the unit's journal.
package osupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// LogDir is where a run's log goes. The run makes it itself: the unit cannot have systemd open
// the file (StandardOutput=truncate:), as systemd opens that before it makes LogsDirectory=,
// so on a machine without the directory the unit failed at once (status 209/STDOUT).
const LogDir = "/var/log/upkeep"

// LogFile is the log of the last run of a mode, which the agent reads.
func LogFile(mode string) string { return filepath.Join(LogDir, "os-"+mode+".log") }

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
	mode := args[0]
	if mode != "security" && mode != "all" {
		return fmt.Errorf("the mode is \"security\" or \"all\", not %q", mode)
	}
	if os.Geteuid() != 0 {
		return errors.New("os-update installs packages and must run as root, in upkeep-os@.service")
	}
	out, logOnly, closeLog, err := openLog(LogFile(mode), os.Stdout)
	if err != nil {
		return err
	}
	defer closeLog()
	look := func(name string) bool { _, err := exec.LookPath(name); return err == nil }
	steps, err := plan(mode, look)
	if err == nil {
		err = run(context.Background(), steps, out)
	}
	if err != nil && logOnly != nil {
		// The caller prints the error too, to the journal; the log needs it for the dashboard.
		fmt.Fprintln(logOnly, "upkeep:", err)
	}
	return err
}

// openLog starts the log at path, emptied, and returns where a run prints: the log and stdout
// both. A unit of before 0.5.1 sends stdout to that same file itself (and stderr after it);
// then stdout alone is used, so nothing is written twice, and logOnly is nil, as an error the
// caller prints to stderr reaches the file anyway.
func openLog(path string, stdout *os.File) (out, logOnly io.Writer, closeLog func(), err error) {
	if a, err := stdout.Stat(); err == nil {
		if b, err := os.Stat(path); err == nil && os.SameFile(a, b) {
			return stdout, nil, func() {}, nil
		}
	}
	// 0755 and 0644: the agent, which sends the log back, runs as a user of its own.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, nil, nil, fmt.Errorf("the log's directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the log: %w", err)
	}
	return io.MultiWriter(f, stdout), f, func() { f.Close() }, nil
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
