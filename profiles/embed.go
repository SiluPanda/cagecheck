package profiles

import (
	_ "embed"
	"strings"
)

//go:embed strict-seatbelt.sb
var StrictSeatbelt string

//go:embed permissive-seatbelt.sb
var PermissiveSeatbelt string

// Entry describes an embedded sandbox profile bundled into the cagecheck binary.
type Entry struct {
	Name        string
	Filename    string
	Description string
	Content     string
}

// All returns all embedded sandbox profiles in canonical order.
func All() []Entry {
	return []Entry{
		{
			Name:        "seatbelt",
			Filename:    "strict-seatbelt.sb",
			Description: "Restrictive macOS Seatbelt (SBPL) profile: denies $HOME reads/writes, .git/hooks writes, network egress, and clipboard.",
			Content:     StrictSeatbelt,
		},
		{
			Name:        "permissive-seatbelt",
			Filename:    "permissive-seatbelt.sb",
			Description: "Baseline read-all / workspace-write macOS Seatbelt profile for reproducing naive wrapper exposure in comparisons.",
			Content:     PermissiveSeatbelt,
		},
	}
}

// Lookup finds an embedded profile by name or alias.
func Lookup(name string) (Entry, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	switch key {
	case "seatbelt", "strict", "strict-seatbelt", "strict-seatbelt.sb":
		return All()[0], true
	case "permissive", "permissive-seatbelt", "permissive-seatbelt.sb":
		return All()[1], true
	default:
		return Entry{}, false
	}
}
