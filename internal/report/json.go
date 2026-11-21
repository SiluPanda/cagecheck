package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/SiluPanda/cagecheck/internal/probes"
)

// RenderJSON encodes a Report as indented JSON.
func RenderJSON(w io.Writer, r *probes.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// LoadReport reads and parses a JSON report file created by `cagecheck --format json`.
func LoadReport(path string) (*probes.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read report %s: %w", path, err)
	}
	var r probes.Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("parse report %s: %w", path, err)
	}
	if r.Tool != "" && r.Tool != probes.ToolName {
		return nil, fmt.Errorf("file %s is not a cagecheck report (tool=%q)", path, r.Tool)
	}
	if len(r.Results) == 0 {
		return nil, fmt.Errorf("report %s contains no probe results", path)
	}
	return &r, nil
}

// CatalogEntry is the JSON shape for `cagecheck list --format json`.
type CatalogEntry struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Category    probes.Category `json:"category"`
	Severity    probes.Severity `json:"severity"`
	Platforms   string          `json:"platforms"`
	Threat      string          `json:"threat"`
	Remediation string          `json:"remediation"`
}

// RenderCatalogJSON writes the probe catalog as indented JSON.
func RenderCatalogJSON(w io.Writer, list []probes.Probe, goos string) error {
	entries := make([]CatalogEntry, 0, len(list))
	for _, p := range list {
		entries = append(entries, CatalogEntry{
			ID:          p.ID,
			Name:        p.Name,
			Category:    p.Category,
			Severity:    p.EffectiveSeverity(goos),
			Platforms:   p.Platforms,
			Threat:      p.Threat,
			Remediation: p.Remediation,
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(entries)
}
