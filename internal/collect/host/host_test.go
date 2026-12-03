package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/report"
	"github.com/valicm/upkeep/internal/version"
)

// Where the files under testdata come from is in testdata/README.

func TestCollect(t *testing.T) {
	noUname := func(context.Context) (string, error) { return "", errors.New("no uname here") }
	tests := []struct {
		dir   string
		goos  string
		arch  string
		uname func(context.Context) (string, error)
		want  report.System
	}{
		{
			dir: "debian-13.0", goos: "linux", arch: "amd64", uname: noUname,
			want: report.System{Kind: "linux", OS: "Debian GNU/Linux 13 (trixie)", OSVersion: "13.0", Kernel: "6.12.38+deb13-cloud-amd64", Arch: "amd64"},
		},
		{
			dir: "debian-13.7", goos: "linux", arch: "arm64", uname: noUname,
			want: report.System{Kind: "linux", OS: "Debian GNU/Linux 13 (trixie)", OSVersion: "13.7", Kernel: "6.12.117+deb13-cloud-amd64", Arch: "arm64"},
		},
		{
			dir: "debian-12.11", goos: "linux", arch: "amd64", uname: noUname,
			want: report.System{Kind: "linux", OS: "Debian GNU/Linux 12 (bookworm)", OSVersion: "12.11", Kernel: "6.1.0-37-amd64", Arch: "amd64"},
		},
		{
			// Ubuntu's /etc/debian_version says "trixie/sid": it must not win.
			dir: "ubuntu-24.04", goos: "linux", arch: "amd64", uname: noUname,
			want: report.System{Kind: "linux", OS: "Ubuntu 24.04 LTS", OSVersion: "24.04", Kernel: "6.8.0-31-generic", Arch: "amd64"},
		},
		{
			dir: "alpine-3.20", goos: "linux", arch: "arm", uname: noUname,
			want: report.System{Kind: "linux", OS: "Alpine Linux v3.20", OSVersion: "3.20.0", Kernel: "6.6.31-0-lts", Arch: "arm"},
		},
		{
			dir: "fedora-43", goos: "linux", arch: "amd64", uname: noUname,
			want: report.System{Kind: "linux", OS: "Fedora Linux 43 (Workstation Edition)", OSVersion: "43", Kernel: "7.2.15-100.fc43.x86_64", Arch: "amd64"},
		},
		{
			// FreeBSD has no /proc: the kernel release comes from uname.
			dir: "freebsd-14.3", goos: "freebsd", arch: "amd64",
			uname: func(context.Context) (string, error) { return "14.3-RELEASE-p7\n", nil },
			want:  report.System{Kind: "freebsd", OS: "FreeBSD 14.3-RELEASE-p7", OSVersion: "14.3-RELEASE-p7", Kernel: "14.3-RELEASE-p7", Arch: "amd64"},
		},
		{
			// Nothing to read and nothing to run still gives a report that can be sent.
			dir: "empty", goos: "linux", arch: "amd64", uname: noUname,
			want: report.System{Kind: "linux", Arch: "amd64"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			c := &collector{root: "testdata/" + tt.dir, goos: tt.goos, arch: tt.arch, uname: tt.uname}
			r := report.Report{System: report.System{Name: "kept"}}
			if err := c.Collect(context.Background(), &r); err != nil {
				t.Fatal(err)
			}
			tt.want.Name = "kept" // the name is the agent's, the collector must leave it
			tt.want.Source = "agent"
			tt.want.AgentVersion = version.String()
			if r.System != tt.want {
				t.Errorf("got  %+v\nwant %+v", r.System, tt.want)
			}
		})
	}
}

func TestBooted(t *testing.T) {
	kernel := time.Date(2025, 9, 17, 10, 0, 0, 0, time.UTC)
	// The line of the interrupts is long on a machine with many of them, and comes before btime.
	const btime = "btime 1758103200\n"
	stat := func(btime string) string {
		return "cpu  2255 34 2290 22625563 6290 127 456 0 0 0\ncpu0 1132 34 1441 11311718 3675 127 438 0 0 0\n" +
			"intr 114930548" + strings.Repeat(" 0", 40000) + "\nctxt 1990473\n" + btime +
			"processes 2915\nprocs_running 1\nprocs_blocked 0\nsoftirq 183433 0 21755 12 39 1137 231 21459 2263\n"
	}
	// proc1 is /proc/1/stat of a process with that name and that field 22.
	proc1 := func(name, start string) string {
		return "1 (" + name + ") S 0 1 1 0 -1 4194560 78713 4183906 167 1913 61 402 11077 2612 20 0 1 0 " + start +
			" 23789568 3391 18446744073709551615 1 1 0 0 0 0 671173123 4096 1260 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	}
	const day = 24 * time.Hour
	tests := []struct {
		name  string
		goos  string // "" is linux
		stat  string // "" is no /proc/stat
		proc1 string // "" is no /proc/1/stat
		want  time.Time
	}{
		{name: "a plain machine", stat: stat(btime), proc1: proc1("systemd", "29"), want: kernel},
		{name: "process 1 took a while to start", stat: stat(btime), proc1: proc1("systemd", "1299"), want: kernel.Add(12 * time.Second)},
		{name: "a container that started later than its host", stat: stat(btime), proc1: proc1("systemd", "25938042"),
			want: kernel.Add(3*day + 3*time.Minute)},
		{name: "a name with a space", stat: stat(btime), proc1: proc1("my init", "8640000"), want: kernel.Add(day)},
		{name: "a name in parentheses of its own", stat: stat(btime), proc1: proc1("(sd-pam)", "8640000"), want: kernel.Add(day)},
		{name: "a name that looks like the fields after it", stat: stat(btime), proc1: proc1("x) S 1 (2 3 4", "8640000"), want: kernel.Add(day)},

		{name: "no /proc/1/stat", stat: stat(btime), want: kernel},
		{name: "process 1 has no fields", stat: stat(btime), proc1: "\n", want: kernel},
		{name: "process 1 has no name", stat: stat(btime), proc1: strings.Repeat("8640000 ", 60), want: kernel},
		{name: "process 1 has a name and nothing after it", stat: stat(btime), proc1: "1 (systemd)", want: kernel},
		{name: "process 1 is cut off before its start", stat: stat(btime), proc1: "1 (systemd) S 0 1 1 0 -1 4194560 78713 4183906 167 1913 61 402 11077 2612 20 0 1 0", want: kernel},
		{name: "the start of process 1 is no number", stat: stat(btime), proc1: proc1("systemd", "soon"), want: kernel},
		{name: "the start of process 1 is negative", stat: stat(btime), proc1: proc1("systemd", "-8640000"), want: kernel},
		{name: "the start of process 1 is too large for a number", stat: stat(btime), proc1: proc1("systemd", "99999999999999999999"), want: kernel},
		{name: "process 1 starts in the future", stat: stat(btime), proc1: proc1("systemd", "9223372036854775807"), want: kernel},

		{name: "no /proc/stat", proc1: proc1("systemd", "29")},
		{name: "nothing at all"},
		{name: "no btime", stat: stat(""), proc1: proc1("systemd", "29")},
		{name: "btime without a value", stat: stat("btime \n")},
		{name: "btime is no number", stat: stat("btime yesterday\n")},
		{name: "btime is zero", stat: stat("btime 0\n"), proc1: proc1("systemd", "8640000")},
		{name: "btime is negative", stat: stat("btime -1758103200\n")},
		{name: "btime is too large for a number", stat: stat("btime 99999999999999999999\n")},
		{name: "btime is in the future", stat: stat("btime 1758103200000\n"), proc1: proc1("systemd", "29")},

		// FreeBSD can have a /proc like Linux, for the programs it runs for Linux.
		{name: "freebsd", goos: "freebsd", stat: stat(btime), proc1: proc1("init", "29")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for path, content := range map[string]string{"/proc/stat": tt.stat, "/proc/1/stat": tt.proc1} {
				if content == "" {
					continue
				}
				path = filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			c := &collector{root: root, goos: "linux", uname: func(context.Context) (string, error) { return "", nil }}
			if tt.goos != "" {
				c.goos = tt.goos
			}
			var r report.Report
			if err := c.Collect(context.Background(), &r); err != nil {
				t.Fatal(err)
			}
			if r.System.Booted != tt.want { // the zone as well: it must be UTC
				t.Errorf("got %s, want %s", r.System.Booted, tt.want)
			}
		})
	}
}

func TestOSVersion(t *testing.T) {
	tests := []struct {
		name   string
		rel    map[string]string
		debian string
		want   string
	}{
		{"debian point release", map[string]string{"ID": "debian", "VERSION_ID": "13"}, "13.7", "13.7"},
		{"debian testing has no VERSION_ID", map[string]string{"ID": "debian"}, "forky/sid", "forky/sid"},
		{"debian without the file", map[string]string{"ID": "debian", "VERSION_ID": "13"}, "", "13"},
		{"raspbian", map[string]string{"ID": "raspbian", "ID_LIKE": "debian", "VERSION_ID": "12"}, "12.12", "12.12"},
		{"ubuntu ignores debian_version", map[string]string{"ID": "ubuntu", "ID_LIKE": "debian", "VERSION_ID": "24.04"}, "trixie/sid", "24.04"},
		{"freebsd keeps the patch level", map[string]string{"ID": "freebsd", "VERSION_ID": "14.3", "VERSION": "14.3-RELEASE-p7"}, "", "14.3-RELEASE-p7"},
		{"only VERSION", map[string]string{"ID": "x", "VERSION": "7 (Core)"}, "", "7 (Core)"},
		{"nothing", map[string]string{}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := osVersion(tt.rel, tt.debian); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUnquote(t *testing.T) {
	tests := []struct{ in, want string }{
		{`debian`, "debian"},
		{`"Debian GNU/Linux 13 (trixie)"`, "Debian GNU/Linux 13 (trixie)"},
		{`'single'`, "single"},
		{`"a \"quoted\" \$word"`, `a "quoted" $word`},
		{`""`, ""},
		{`"`, `"`},
		{`  43  `, "43"},
	}
	for _, tt := range tests {
		if got := unquote(tt.in); got != tt.want {
			t.Errorf("unquote(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// The real collector must work on the machine the tests run on, whatever that is.
func TestNewOnThisMachine(t *testing.T) {
	c := New(Config{})
	if c.Name() != "host" {
		t.Errorf("name %q", c.Name())
	}
	var r report.Report
	if err := c.Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	if r.System.Kind == "" || r.System.Arch == "" || r.System.Source != "agent" || r.System.Kernel == "" {
		t.Errorf("incomplete: %+v", r.System)
	}
	if b := r.System.Booted; b.After(time.Now()) || runtime.GOOS == "linux" && b.IsZero() {
		t.Errorf("booted %s", b)
	}
}
