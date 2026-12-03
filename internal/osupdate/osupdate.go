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
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// LogDir is where a run's log goes. The run makes it itself: the unit cannot have systemd open
// the file (StandardOutput=truncate:), as systemd opens that before it makes LogsDirectory=,
// so on a machine without the directory the unit failed at once (status 209/STDOUT).
const LogDir = "/var/log/upkeep"

// LogFile is the log of the last run of a mode, which the agent reads.
func LogFile(mode string) string { return filepath.Join(LogDir, "os-"+mode+".log") }

// finished is the last line of a run whose every step worked.
const finished = "upkeep: finished"

// Finished reports whether log is that of a run whose every step worked. One where a step
// failed ends with the error instead, and one that was cut off with whatever came last.
func Finished(log []byte) bool { return strings.HasSuffix(string(log), finished+"\n") }

// OldLists reports whether log is that of a run for which apt-get could not fetch every package
// list. It only warns about that, and goes on with the lists it has.
func OldLists(log []byte) bool {
	return strings.Contains(string(log), "\nW: Some index files failed to download.")
}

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
// once, as it does when another apt holds dpkg's lock. It does not wait for its other locks, nor
// does unattended-upgrade for any: there the step is repeated, see lockHeld.
var waitForLock = []string{"-o", "DPkg::Lock::Timeout=600"}

// How often, and for how long, a step is repeated that fails because of somebody else's lock.
const (
	lockEvery = 30 * time.Second
	lockFor   = 10 * time.Minute
)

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
			// After a dpkg that was interrupted, unattended-upgrade only says that it did not get
			// the lock. apt-get says what is wrong, and waits for a lock that is really held.
			check := step{"apt-get", append(append([]string{}, waitForLock...), "check")}
			return []step{update, check, {"unattended-upgrade", []string{"-v"}}}, nil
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
	outliveJournal()
	out, logOnly, closeLog, err := openLog(LogFile(mode), os.Stdout)
	if err != nil {
		return err
	}
	defer closeLog()
	look := func(name string) bool { _, err := exec.LookPath(name); return err == nil }
	steps, err := plan(mode, look)
	if err == nil {
		err = run(context.Background(), steps, out, lockEvery, lockFor)
	}
	switch {
	case err == nil:
		fmt.Fprintln(out, finished)
	case logOnly != nil:
		// The caller prints the error too, to the journal; the log needs it for the dashboard.
		fmt.Fprintln(logOnly, "upkeep:", err)
	}
	return err
}

// outliveJournal keeps a run going when nobody reads its stdout or stderr any more: a Go program
// dies of SIGPIPE then, and takes the package manager with it. One that asked for the signal gets
// an error from the write instead. Not signal.Ignore: the package manager would inherit that, and
// scripts in packages rely on SIGPIPE.
func outliveJournal() { signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE) }

// both gives what a run prints to the log and to the journal. It never returns an error: that
// would close the pipe the package manager prints to, and dpkg would die of it in the middle.
// What one of them cannot take, because the disk is full or journald restarts, still goes to
// the other.
type both []io.Writer

func (b both) Write(p []byte) (int, error) {
	for _, w := range b {
		w.Write(p)
	}
	return len(p), nil
}

// openLog starts the log at path, emptied, and returns where a run prints: the log and stdout
// both. A unit of before 0.5.1 sends stdout to that same file itself (and stderr after it);
// then stdout alone is used, so nothing is written twice, and logOnly is nil, as an error the
// caller prints to stderr reaches the file anyway.
func openLog(path string, stdout *os.File) (out, logOnly io.Writer, closeLog func(), err error) {
	if a, err := stdout.Stat(); err == nil {
		if b, err := os.Stat(path); err == nil && os.SameFile(a, b) {
			return both{stdout}, nil, func() {}, nil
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
	return both{f, stdout}, f, func() { f.Close() }, nil
}

// run runs the steps. One that fails because another process holds a lock is repeated, every so
// often and for at most so long.
func run(ctx context.Context, steps []step, out io.Writer, every, atMost time.Duration) error {
	for _, s := range steps {
		var held time.Time // when the step first met a lock
		for {
			said, err := s.run(ctx, out)
			if err == nil {
				break
			}
			err = fmt.Errorf("%s: %w", s, err)
			if !lockHeld(said) {
				return err
			}
			if held.IsZero() {
				held = time.Now()
			}
			if time.Since(held) >= atMost {
				return fmt.Errorf("%w: another process held a lock for %s", err, atMost)
			}
			fmt.Fprintf(out, "upkeep: another process holds a lock, trying again in %s\n", every)
			time.Sleep(every)
		}
	}
	if _, err := os.Stat("/run/reboot-required"); err == nil {
		fmt.Fprintln(out, "A reboot is waiting for these updates.")
	}
	return nil
}

// run runs the step once and returns the end of what it printed.
func (s step) run(ctx context.Context, out io.Writer) (string, error) {
	fmt.Fprintf(out, "$ %s\n", s)
	cmd := exec.CommandContext(ctx, s.name, s.args...)
	// In English, for lockWords: unattended-upgrade goes by LANGUAGE before LC_ALL.
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "LC_ALL=C.UTF-8", "LANGUAGE=")
	said := &tail{out: out}
	cmd.Stdout, cmd.Stderr = said, said
	cmd.Stdin = nil
	err := cmd.Run()
	return string(said.end), err
}

// tail passes on what is written to it and keeps the end.
type tail struct {
	out io.Writer
	end []byte
}

// tailKept is enough for unattended-upgrade, which lists every package it did not install after
// it said that it met a lock.
const tailKept = 64 << 10

func (t *tail) Write(p []byte) (int, error) {
	t.end = append(t.end, p...)
	t.end = t.end[max(0, len(t.end)-tailKept):]
	return t.out.Write(p)
}

var (
	// lockWords are what apt-get, unattended-upgrade and dnf 5 say when another process holds a
	// lock. An apt-get that waited for dpkg's, and in vain, says something else.
	lockWords = regexp.MustCompile(`E: ?Could not get lock |^Lock could not be acquired|^Lock file is already taken|^Transaction failed: Failed to obtain rpm transaction lock`)
	// afterLockWords starts the lines that can follow.
	afterLockWords = regexp.MustCompile(`^(E: |W: |N: |Cache lock can not be acquired|Package |Warning: )`)
)

// lockHeld reports whether a step that failed, and said this in the end, met a lock that another
// process holds. Only the last words count: further up, apt may have waited for a lock and got
// it, and a package's script may have met one of its own.
func lockHeld(said string) bool {
	for _, line := range slices.Backward(strings.Split(strings.TrimSpace(said), "\n")) {
		if lockWords.MatchString(line) {
			return true
		}
		if !afterLockWords.MatchString(line) {
			break
		}
	}
	return false
}
