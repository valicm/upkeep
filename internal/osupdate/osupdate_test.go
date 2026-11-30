package osupdate

import (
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
