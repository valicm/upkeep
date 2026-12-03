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
	"testing"
	"time"
)

func TestPlan(t *testing.T) {
	has := func(names ...string) func(string) bool {
		return func(n string) bool {
			for _, x := range names {
				if x == n {
					return true
				}
			}
			return false
		}
	}
	join := func(steps []step) string {
		var s []string
		for _, st := range steps {
			s = append(s, st.String())
		}
		return strings.Join(s, " && ")
	}
	for _, c := range []struct {
		mode string
		look func(string) bool
		want string // "" for an error
	}{
		{"all", has("apt-get"), "apt-get -o DPkg::Lock::Timeout=600 update && apt-get -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade"},
		{"security", has("apt-get", "unattended-upgrade"), "apt-get -o DPkg::Lock::Timeout=600 update && apt-get -o DPkg::Lock::Timeout=600 check && unattended-upgrade -v"},
		{"security", has("apt-get"), ""},
		{"all", has("dnf"), "dnf -y upgrade --refresh"},
		{"security", has("dnf"), "dnf -y upgrade --refresh --security"},
		{"all", has(), ""},
		{"everything", has("apt-get"), ""},
	} {
		steps, err := plan(c.mode, c.look)
		switch {
		case c.want == "" && err == nil:
			t.Errorf("%s: no error, %s", c.mode, join(steps))
		case c.want != "" && (err != nil || join(steps) != c.want):
			t.Errorf("%s: %v\n got %s\nwant %s", c.mode, err, join(steps), c.want)
		}
	}
}

func TestOpenLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing", "os-security.log")

	// A unit that leaves stdout to the journal: the directory is made, the log written, and
	// stdout gets it too.
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	out, logOnly, closeLog, err := openLog(path, stdout)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(out, "$ apt-get update")
	fmt.Fprintln(logOnly, "upkeep: failed")
	closeLog()
	if got, _ := os.ReadFile(path); string(got) != "$ apt-get update\nupkeep: failed\n" {
		t.Errorf("the log has %q", got)
	}
	if got, _ := os.ReadFile(stdout.Name()); string(got) != "$ apt-get update\n" {
		t.Errorf("stdout has %q", got)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the log's mode: %v %v", fi.Mode(), err)
	}

	// The next run empties it.
	out, _, closeLog, err = openLog(path, stdout)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(out, "$ dnf -y upgrade --refresh")
	closeLog()
	if got, _ := os.ReadFile(path); string(got) != "$ dnf -y upgrade --refresh\n" {
		t.Errorf("the second run's log has %q", got)
	}

	// A unit of before that sends stdout to the log itself: written once, through stdout.
	same, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer same.Close()
	out, logOnly, closeLog, err = openLog(path, same)
	if err != nil {
		t.Fatal(err)
	}
	if logOnly != nil {
		t.Error("logOnly is set when stdout is the log")
	}
	fmt.Fprintln(out, "$ unattended-upgrade -v")
	closeLog()
	if got, _ := os.ReadFile(path); string(got) != "$ unattended-upgrade -v\n" {
		t.Errorf("the log has %q", got)
	}
}

func TestFinished(t *testing.T) {
	for log, want := range map[string]bool{
		"$ apt-get update\nA reboot is waiting for these updates.\n" + finished + "\n": true,
		"$ dnf -y upgrade --refresh\nno newline at the end" + finished + "\n":          true,
		"": false,
		"$ apt-get update\nupkeep: apt-get update: exit status 100\n": false,
		finished + "\nSetting up openssl (3.5.4)\n":                   false,
	} {
		if got := Finished([]byte(log)); got != want {
			t.Errorf("%q: %v", log, got)
		}
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// A log or a journal that takes nothing must not stop the package manager, nor the other one.
func TestRunWithBrokenLog(t *testing.T) {
	steps := []step{{"sh", []string{"-c", "for i in 1 2 3 4 5; do echo line $i; sleep 0.02; done"}}}
	for _, broken := range []func(io.Writer) both{
		func(good io.Writer) both { return both{broken{}, good} },
		func(good io.Writer) both { return both{good, broken{}} },
	} {
		var good strings.Builder
		if err := run(context.Background(), steps, broken(&good), 0, 0); err != nil {
			t.Error(err)
		}
		if want := "$ " + steps[0].String() + "\nline 1\nline 2\nline 3\nline 4\nline 5\n"; !strings.HasPrefix(good.String(), want) {
			t.Errorf("got %q", good.String())
		}
	}
}

// Nor may a stdout that nobody reads any more. The test runs itself again for that, as a process
// that is in its way, and looks at the log that one leaves.
func TestRunWithBrokenStdout(t *testing.T) {
	if path := os.Getenv("UPKEEP_TEST_LOG"); path != "" {
		outliveJournal()
		log, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		// The shell sends itself a SIGPIPE, and must die of it as everywhere else.
		err = run(context.Background(), []step{{"sh", []string{"-c", "echo one; echo two; kill -PIPE $$; echo three"}}}, both{log, os.Stdout}, 0, 0)
		fmt.Fprintln(log, err)
		os.Exit(0)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	path := filepath.Join(t.TempDir(), "log")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunWithBrokenStdout$")
	cmd.Env = append(os.Environ(), "UPKEEP_TEST_LOG="+path)
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Run(); err != nil {
		t.Error(err)
	}
	if got, _ := os.ReadFile(path); !strings.HasSuffix(string(got), "\none\ntwo\nsh -c echo one; echo two; kill -PIPE $$; echo three: signal: broken pipe\n") {
		t.Errorf("the log has %q", got)
	}
}

// What apt-get 2.8 and 3.0 and unattended-upgrade 2.9 and 2.12 print when each lock is held.
const (
	listsHeld = "Reading package lists...\n" +
		"E: Could not get lock /var/lib/apt/lists/lock. It is held by process 1628 (python3)\n" +
		"E: Unable to lock directory /var/lib/apt/lists/\n"
	archivesHeld = "Reading package lists...\nBuilding dependency tree...\nReading state information...\nCalculating upgrade...\n" +
		"E: Could not get lock /var/cache/apt/archives/lock. It is held by process 1646 (python3)\n" +
		"E: Unable to lock directory /var/cache/apt/archives/\n"
	waiting        = "Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1680 (python3)...\n"
	waitedInVain   = waiting + waiting + "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?\n"
	dpkgHeld       = "E: Could not get lock /var/lib/dpkg/lock. It is held by process 1843 (python3)\nE: Unable to lock the administration directory (/var/lib/dpkg/), is another process using it?\n"
	unattendedHeld = "Starting unattended upgrades script\nLock could not be acquired (another package manager running?)\nCache lock can not be acquired, exiting\n"
	unattendedTwo  = "Lock file is already taken, exiting\n"
	unattendedArch = "Writing dpkg log to /var/log/unattended-upgrades/unattended-upgrades-dpkg.log\n" +
		"Exception: Failed to lock directory /var/cache/apt/archives/: E:Could not get lock /var/cache/apt/archives/lock. It is held by process 8983 (python3)\n" +
		"Package git is kept back because a related package is kept back or due to local apt_preferences(5).\n" +
		"Package git-man is kept back because a related package is kept back or due to local apt_preferences(5).\n"
	// And dnf 5.2.
	rpmHeld = "Transaction failed: Failed to obtain rpm transaction lock. Another transaction is in progress.\n" +
		"Warning: skipped OpenPGP checks for 2 packages from repository: local\n"
)

func TestLockHeld(t *testing.T) {
	for _, held := range []string{listsHeld, archivesHeld, dpkgHeld, unattendedHeld, unattendedTwo, unattendedArch, rpmHeld} {
		if !lockHeld(held) {
			t.Errorf("not seen: %s", held)
		}
	}
	for _, other := range []string{
		"",
		"E: Failed to fetch https://deb.example.net/dists/trixie/InRelease  Could not connect\nE: Some index files failed to download.\n",
		// It waited for the lock and got it, or waited long enough.
		waiting + waiting + "Reading package lists...\nE: Unable to correct problems, you have held broken packages.\n",
		waitedInVain,
		// A package's script ran apt-get itself.
		"Setting up bad (1.0) ...\n" + dpkgHeld + "dpkg: error processing package bad (--configure):\n" +
			" installed bad package post-installation script subprocess returned error exit status 100\n" +
			"Errors were encountered while processing:\n bad\nE: Sub-process /usr/bin/dpkg returned an error code (1)\n",
	} {
		if lockHeld(other) {
			t.Errorf("taken for a held lock: %s", other)
		}
	}
}

func TestRunRepeats(t *testing.T) {
	dir := t.TempDir()
	// apt is a command that says words and fails the first times it is run, and counts them all.
	apt := func(name, words string, times int) step {
		return step{"sh", []string{"-c", fmt.Sprintf("echo x >>%[1]s; test $(wc -l <%[1]s) -gt %[2]d || { printf '%%s' '%[3]s'; exit 100; }", filepath.Join(dir, name), times, words)}}
	}
	ran := func(name string) int {
		got, _ := os.ReadFile(filepath.Join(dir, name))
		return len(got) / 2
	}

	var out strings.Builder
	if err := run(context.Background(), []step{apt("update", listsHeld, 2), apt("upgrade", unattendedHeld, 1)}, &out, time.Millisecond, time.Minute); err != nil {
		t.Error(err)
	}
	if ran("update") != 3 || ran("upgrade") != 2 || strings.Count(out.String(), "upkeep: another process holds a lock, trying again in 1ms\n") != 3 {
		t.Errorf("update ran %d times, upgrade %d:\n%s", ran("update"), ran("upgrade"), out.String())
	}

	// Not for ever.
	err := run(context.Background(), []step{apt("held", archivesHeld, 1000)}, io.Discard, time.Millisecond, 30*time.Millisecond)
	if err == nil || !strings.HasSuffix(err.Error(), "exit status 100: another process held a lock for 30ms") || ran("held") < 2 {
		t.Errorf("a lock that stays: %v, after %d tries", err, ran("held"))
	}

	// And nothing else.
	err = run(context.Background(), []step{apt("broken", "E: Sub-process /usr/bin/dpkg returned an error code (1)\n", 1), apt("after", "", 0)}, io.Discard, time.Millisecond, time.Minute)
	if err == nil || ran("broken") != 1 || ran("after") != 0 {
		t.Errorf("another failure: %v, after %d tries; the next step ran %d times", err, ran("broken"), ran("after"))
	}
}

// lockHeld knows English alone.
func TestRunInEnglish(t *testing.T) {
	t.Setenv("LANGUAGE", "de")
	said, err := step{"sh", []string{"-c", `echo "$LC_ALL$LANGUAGE"`}}.run(context.Background(), io.Discard)
	if err != nil || said != "C.UTF-8\n" {
		t.Errorf("%q, %v", said, err)
	}
}

// A run that unattended-upgrade ends with the list of hundreds of packages is still understood.
func TestTailKeepsTheEnd(t *testing.T) {
	var out strings.Builder
	w := &tail{out: &out}
	for range 1000 {
		fmt.Fprintln(w, "Get:1 https://deb.example.net trixie InRelease [1 kB]")
	}
	fmt.Fprint(w, unattendedArch)
	for i := range 400 {
		fmt.Fprintf(w, "Package lib%d is kept back because a related package is kept back or due to local apt_preferences(5).\n", i)
	}
	if len(w.end) != tailKept || !strings.HasSuffix(out.String(), string(w.end)) || !lockHeld(string(w.end)) {
		t.Errorf("kept %d bytes of %d", len(w.end), out.Len())
	}
}
