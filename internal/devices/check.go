package devices

import (
	"fmt"
	"strings"

	"github.com/dirnei/wirt/internal/profiles"
	"github.com/dirnei/wirt/internal/store"
)

// Problem is a stored device that does not fit a profiles file.
type Problem struct {
	Device store.Device
	Reason string
}

func (p Problem) String() string {
	return fmt.Sprintf("device %s/%s (%s, profile %s): %s", p.Device.UserName, p.Device.Name, p.Device.Address, p.Device.Profile, p.Reason)
}

// Check returns every device whose profile is missing from cfg or whose address is outside
// its profile's range or reserved. Devices that are being removed are ignored.
func Check(cfg *profiles.Config, devices []store.Device) []Problem {
	var out []Problem
	for _, d := range devices {
		if d.State != store.StateActive {
			continue
		}
		p, ok := cfg.Profile(d.Profile)
		switch {
		case !ok:
			out = append(out, Problem{d, fmt.Sprintf("profile %s is no longer in the profiles file", d.Profile)})
		case !p.Range.Contains(d.Address):
			out = append(out, Problem{d, fmt.Sprintf("address is outside the range %s of profile %s", p.Range, p.Name)})
		case cfg.IsReserved(d.Address):
			out = append(out, Problem{d, "address is reserved in the profiles file or the server's own"})
		}
	}
	return out
}

// ProblemsError joins problems into one error.
type ProblemsError []Problem

func (e ProblemsError) Error() string {
	lines := make([]string, len(e))
	for i, p := range e {
		lines[i] = p.String()
	}
	return fmt.Sprintf("%d device(s) do not fit the profiles file:\n  %s", len(e), strings.Join(lines, "\n  "))
}
