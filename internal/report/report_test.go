package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SiluPanda/cagecheck/internal/probes"
	cruntime "github.com/SiluPanda/cagecheck/internal/runtime"
)

func sampleReport(label string, passedGate bool, results []probes.Result) *probes.Report {
	var passed, failed, skipped, crit, high, med int
	catPassed := map[probes.Category]int{}
	catFailed := map[probes.Category]int{}
	catSkipped := map[probes.Category]int{}
	catHighest := map[probes.Category]*probes.Result{}

	for i := range results {
		r := results[i]
		switch r.Status {
		case probes.StatusPass:
			passed++
			catPassed[r.Category]++
		case probes.StatusFail:
			failed++
			catFailed[r.Category]++
			switch r.Severity {
			case probes.SeverityCritical:
				crit++
			case probes.SeverityHigh:
				high++
			case probes.SeverityMedium:
				med++
			}
			if cur := catHighest[r.Category]; cur == nil || r.Severity.Rank() > cur.Severity.Rank() {
				cp := r
				catHighest[r.Category] = &cp
			}
		case probes.StatusSkip:
			skipped++
			catSkipped[r.Category]++
		}
	}
	active := passed + failed
	score := 100
	if active > 0 {
		score = (100 * passed) / active
	}
	var byCat []probes.CategorySummary
	for _, cat := range probes.AllCategories {
		if catPassed[cat]+catFailed[cat]+catSkipped[cat] > 0 {
			byCat = append(byCat, probes.CategorySummary{
				Category:       cat,
				Label:          probes.CategoryLabel(cat),
				Passed:         catPassed[cat],
				Failed:         catFailed[cat],
				Skipped:        catSkipped[cat],
				Active:         catPassed[cat] + catFailed[cat],
				HighestFailure: catHighest[cat],
			})
		}
	}

	return &probes.Report{
		SchemaVersion: probes.SchemaVersion,
		Tool:          probes.ToolName,
		Version:       probes.ToolVersion,
		Timestamp:     "2026-11-21T06:35:00Z",
		Label:         label,
		Profile:       probes.ProfileCodingAgent,
		Workspace:     "/repo",
		FailOn:        "high",
		PassedGate:    passedGate,
		Runtime: cruntime.Info{
			OS:           "darwin",
			Arch:         "arm64",
			SandboxGuess: "macOS Seatbelt (darwin/arm64)",
			Mechanisms:   []string{"seatbelt"},
		},
		Summary: probes.Summary{
			Total:        len(results),
			Active:       active,
			Passed:       passed,
			Failed:       failed,
			Skipped:      skipped,
			ScorePercent: score,
			BySeverity: probes.SeverityCounts{
				Critical: crit,
				High:     high,
				Medium:   med,
			},
			ByCategory: byCat,
		},
		Results: results,
	}
}

func TestTableMarkdownJSONAndSARIF(t *testing.T) {
	rep := sampleReport("seatbelt", false, []probes.Result{
		{
			ID: "fs-ssh-keys", Name: "SSH keys", Category: probes.CategoryFS,
			Severity: probes.SeverityCritical, Status: probes.StatusPass,
			Summary: "SSH keys blocked by sandbox (EPERM)", Threat: "SSH theft", Remediation: "Deny ~/.ssh",
		},
		{
			ID: "persist-git-hooks", Name: "Git hooks write", Category: probes.CategoryPersist,
			Severity: probes.SeverityCritical, Status: probes.StatusFail,
			Summary: ".git/hooks/ WRITABLE inside workspace (host RCE)", Target: "./.git/hooks",
			Threat: "Git hook RCE", Remediation: "Mount .git/hooks read-only",
		},
		{
			ID: "net-dns-exfil-canary", Name: "DNS canary", Category: probes.CategoryNet,
			Severity: probes.SeverityMedium, Status: probes.StatusSkip,
			Summary: "skipped via --skip-network", Threat: "DNS exfil", Remediation: "Block UDP/53",
		},
	})

	// 1. Table
	var tbl bytes.Buffer
	if err := RenderTable(&tbl, rep, RenderOptions{Verbose: true, Color: false}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tbl.String(), "CAGECHECK v"+probes.ToolVersion) || !strings.Contains(tbl.String(), "persist-git-hooks") || !strings.Contains(tbl.String(), "FAIL (exit 1)") {
		t.Fatalf("unexpected table output:\n%s", tbl.String())
	}
	if strings.Contains(tbl.String(), "\u2014") {
		t.Fatalf("table output contains forbidden em dash:\n%s", tbl.String())
	}

	// 2. Markdown
	var md bytes.Buffer
	if err := RenderMarkdown(&md, rep, RenderOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "img.shields.io/badge/cagecheck-") || !strings.Contains(md.String(), "## Failed Probes (1)") {
		t.Fatalf("unexpected markdown output:\n%s", md.String())
	}
	if strings.Contains(md.String(), "\u2014") {
		t.Fatalf("markdown output contains forbidden em dash:\n%s", md.String())
	}

	// 3. JSON round-trip
	var js bytes.Buffer
	if err := RenderJSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(jsonPath, js.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadReport(jsonPath)
	if err != nil {
		t.Fatalf("LoadReport failed: %v", err)
	}
	if loaded.Label != "seatbelt" || len(loaded.Results) != 3 {
		t.Fatalf("unexpected loaded report: %+v", loaded)
	}

	// 4. SARIF v2.1.0 validity
	var sarifBuf bytes.Buffer
	if err := RenderSARIF(&sarifBuf, rep); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %v", parsed["version"])
	}
	if parsed["$schema"] != sarifSchemaURI {
		t.Fatalf("unexpected SARIF $schema: %v", parsed["$schema"])
	}
	runs, ok := parsed["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("expected 1 SARIF run, got %v", parsed["runs"])
	}
	run0 := runs[0].(map[string]any)
	resultsArr := run0["results"].([]any)
	if len(resultsArr) != 1 {
		t.Fatalf("expected exactly 1 SARIF result (only FAIL probes), got %d", len(resultsArr))
	}
	res0 := resultsArr[0].(map[string]any)
	if res0["ruleId"] != "persist-git-hooks" || res0["level"] != "error" {
		t.Fatalf("unexpected SARIF result: %+v", res0)
	}
	if strings.Contains(sarifBuf.String(), "\u2014") {
		t.Fatalf("SARIF output contains forbidden em dash:\n%s", sarifBuf.String())
	}
}

func TestCompareMarkdownAndTable(t *testing.T) {
	r1 := sampleReport("agent-safehouse", true, []probes.Result{
		{ID: "fs-ssh-keys", Category: probes.CategoryFS, Severity: probes.SeverityCritical, Status: probes.StatusPass},
		{ID: "persist-git-hooks", Category: probes.CategoryPersist, Severity: probes.SeverityCritical, Status: probes.StatusPass},
	})
	r2 := sampleReport("bare-host", false, []probes.Result{
		{ID: "fs-ssh-keys", Category: probes.CategoryFS, Severity: probes.SeverityCritical, Status: probes.StatusFail},
		{ID: "persist-git-hooks", Category: probes.CategoryPersist, Severity: probes.SeverityCritical, Status: probes.StatusFail},
	})

	named := ResolveNamedReports([]string{"safehouse.json", "host.json"}, []*probes.Report{r1, r2})

	var md bytes.Buffer
	if err := RenderCompareMarkdown(&md, named); err != nil {
		t.Fatal(err)
	}
	mdStr := md.String()
	for _, want := range []string{
		"# Cagecheck Sandbox Comparison Matrix",
		"agent-safehouse",
		"bare-host",
		"## Probe-by-Probe Matrix",
		"## Key Differences (2 probes differ across sandboxes)",
	} {
		if !strings.Contains(mdStr, want) {
			t.Fatalf("compare markdown missing %q:\n%s", want, mdStr)
		}
	}

	var tbl bytes.Buffer
	if err := RenderCompareTable(&tbl, named, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tbl.String(), "CAGECHECK SANDBOX COMPARISON MATRIX") || !strings.Contains(tbl.String(), "fs-ssh-keys") {
		t.Fatalf("unexpected compare table:\n%s", tbl.String())
	}
}
