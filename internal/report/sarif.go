package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/SiluPanda/cagecheck/internal/probes"
)

const sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool        `json:"tool"`
	Results    []sarifResult    `json:"results"`
	Properties map[string]any   `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                 `json:"id"`
	Name                 string                 `json:"name,omitempty"`
	ShortDescription     sarifMessage           `json:"shortDescription"`
	FullDescription      sarifMessage           `json:"fullDescription,omitempty"`
	Help                 sarifMessage           `json:"help,omitempty"`
	DefaultConfiguration sarifRuleConfig        `json:"defaultConfiguration"`
	Properties           map[string]any         `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID     string           `json:"ruleId"`
	Level      string           `json:"level"`
	Message    sarifMessage     `json:"message"`
	Locations  []sarifLocation  `json:"locations,omitempty"`
	Properties map[string]any   `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// RenderSARIF emits a SARIF v2.1.0 document compatible with GitHub Code Scanning.
func RenderSARIF(w io.Writer, r *probes.Report) error {
	rules := make([]sarifRule, 0, len(r.Results))
	results := make([]sarifResult, 0)

	for _, res := range r.Results {
		level := sarifLevel(res.Severity)
		rules = append(rules, sarifRule{
			ID:               res.ID,
			Name:             res.Name,
			ShortDescription: sarifMessage{Text: res.Name},
			FullDescription:  sarifMessage{Text: res.Threat},
			Help:             sarifMessage{Text: fmt.Sprintf("Remediation: %s", res.Remediation)},
			DefaultConfiguration: sarifRuleConfig{
				Level: level,
			},
			Properties: map[string]any{
				"tags":              []string{"security", "sandbox", string(res.Category)},
				"security-severity": sarifSecuritySeverity(res.Severity),
				"precision":         "high",
			},
		})

		if res.Status != probes.StatusFail {
			continue
		}

		locURI := res.Target
		if locURI == "" {
			locURI = r.Workspace
		}
		msg := res.Summary
		if res.Detail != "" {
			msg = fmt.Sprintf("%s — %s", res.Summary, res.Detail)
		}

		results = append(results, sarifResult{
			RuleID:  res.ID,
			Level:   level,
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: locURI},
					},
				},
			},
			Properties: map[string]any{
				"category":    res.Category,
				"severity":    res.Severity,
				"remediation": res.Remediation,
			},
		})
	}

	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           probes.ToolName,
						Version:        r.Version,
						InformationURI: "https://github.com/SiluPanda/cagecheck",
						Rules:          rules,
					},
				},
				Results: results,
				Properties: map[string]any{
					"runtime":       r.Runtime.SandboxGuess,
					"profile":       r.Profile,
					"score_percent": r.Summary.ScorePercent,
					"passed_gate":   r.PassedGate,
				},
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(sev probes.Severity) string {
	switch sev {
	case probes.SeverityCritical, probes.SeverityHigh:
		return "error"
	case probes.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func sarifSecuritySeverity(sev probes.Severity) string {
	switch sev {
	case probes.SeverityCritical:
		return "9.5"
	case probes.SeverityHigh:
		return "7.5"
	case probes.SeverityMedium:
		return "5.0"
	default:
		return "2.5"
	}
}
