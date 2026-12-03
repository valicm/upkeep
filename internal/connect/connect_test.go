package connect

import (
	"context"
	"testing"
	"time"

	"github.com/valicm/upkeep/internal/collect"
	"github.com/valicm/upkeep/internal/report"
)

type source struct{}

func (source) Name() string { return "homeassistant" }
func (source) Fetch(context.Context) (*report.Report, error) {
	return &report.Report{System: report.System{Kind: "homeassistant", OS: "Home Assistant OS"}}, nil
}

// An agent that runs as an app inside Home Assistant only knows when its container started. The
// dashboard must not show that as the appliance's start. Next to the appliance, the machine is
// the agent's own.
func TestBooted(t *testing.T) {
	booted := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		c    collect.Collector
		want time.Time
	}{
		{"on the appliance", AsSelf(source{}), time.Time{}},
		{"on a machine next to it", AsCollector(source{}), booted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := report.Report{System: report.System{Name: "homeassistant", Kind: "linux", Source: "agent", Booted: booted}}
			if err := tc.c.Collect(context.Background(), &r); err != nil {
				t.Fatal(err)
			}
			if !r.System.Booted.Equal(tc.want) {
				t.Errorf("booted %s, want %s", r.System.Booted, tc.want)
			}
		})
	}
}
