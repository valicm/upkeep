package osupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		{"security", has("apt-get", "unattended-upgrade"), "apt-get -o DPkg::Lock::Timeout=600 update && unattended-upgrade -v"},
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
