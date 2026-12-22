package headunit

import (
	"fmt"
	"strings"

	"github.com/W-Floyd/go-unbrick/internal/facts"
)

// AddList appends label as its own line when there is more than one item,
// each item then indented on its own line below it; with 0 or 1 items it's
// one line like every other field here, not a label with nothing or one
// orphaned sub-item under it. Several of these facts pack multiple
// semicolon-joined clauses (modem variants, boot-posture checks, TA
// references) into one string meant for machine comparison (--why, --learn);
// splitting only at render time keeps that value intact for those.
func AddList(out *[]string, label string, items []string) {
	switch len(items) {
	case 0:
	case 1:
		*out = append(*out, fmt.Sprintf("%s: %s", label, items[0]))
	default:
		*out = append(*out, label+":")
		for _, it := range items {
			*out = append(*out, "  "+it)
		}
	}
}

// components are the firmware builds a package ships for the unit's other parts.
var components = []struct {
	key  facts.Fact[string]
	name string
}{{facts.ModemVersion, "modem"}, {GPSFirmware, "GPS"}}

// lines are the facts below the components, in the order a report shows them.
// list facts hold several items joined with "; ".
var lines = []struct {
	key   facts.Fact[string]
	label string
	list  bool
}{
	{DeviceTree, "Device tree", false},
	{ModemDeviceTree, "Modem device tree", false},
	{ModemFirmware, "Modem firmware", true},
	{ImageKey, "Image key (etc/image.dat)", false},
	{ImageIV, "Image IV (etc/iv.dat)", false},
	{SourceProduct, "Source product", false},
	{SourceDates, "Source dates", false},
	{LKSourceTarget, "LK source target", true},
	{LKSourceBuild, "LK source build", true},
	{LKSourceRecovery, "LK source recovery", true},
	{UBootSourceConfig, "U-Boot source config", true},
	{SourceUpdateVerify, "Update verification (source)", false},
	{SourceUpdateKey, "Update verification key", false},
	{SourceSecurity, "Source trust-chain changes", true},
	{SourceStorage, "Source storage changes", true},
	{SourceCVEs, "Source CVE references", false},
	{SourceTickets, "Source tickets", false},
	{SourceComponents, "Source components", true},
	{SourceNotices, "Source notices", true},
	{KernelVersion, "Kernel", false},
	{KernelArch, "Kernel arch", false},
	{KernelConfig, "Kernel config", false},
	{KernelCmdline, "Kernel cmdline", false},
	{BootPosture, "Boot posture", true},
	{TAReferences, "LK TA references", true},
}

// Lines renders the head-unit facts b holds. comps are components of the caller's
// own to list first; secret, if not nil, renders a key or IV (say, whether it is
// known already).
func Lines(b *facts.Bag, comps []string, secret func(string) string) []string {
	var out []string
	for _, c := range components {
		if v, ok := facts.Get(b, c.key); ok {
			comps = append(comps, c.name+" "+v)
		}
	}
	AddList(&out, "Components", comps)
	for _, l := range lines {
		v, ok := facts.Get(b, l.key)
		if !ok {
			continue
		}
		if secret != nil && (l.key.Name() == ImageKey.Name() || l.key.Name() == ImageIV.Name()) {
			v = secret(v)
		}
		if l.list {
			AddList(&out, l.label, strings.Split(v, "; "))
		} else {
			out = append(out, l.label+": "+v)
		}
	}
	return out
}
