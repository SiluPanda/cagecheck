package report

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/SiluPanda/cagecheck/internal/probes"
)

// NamedReport pairs a parsed Report with its source path and resolved column label.
type NamedReport struct {
	Path   string
	Label  string
	Report *probes.Report
}

// ResolveNamedReports assigns unique human-friendly column names to loaded reports.
func ResolveNamedReports(paths []string, reports []*probes.Report) []NamedReport {
	out := make([]NamedReport, len(reports))
	counts := make(map[string]int, len(reports))

	for i, r := range reports {
		label := strings.TrimSpace(r.Label)
		if label == "" && i < len(paths) {
			base := filepath.Base(paths[i])
			label = strings.TrimSuffix(base, filepath.Ext(base))
		}
		if label == "" {
			label = r.Runtime.SandboxGuess
		}
		if label == "" {
			label = fmt.Sprintf("sandbox-%d", i+1)
		}
		counts[label]++
		out[i] = NamedReport{
			Path:   paths[i],
			Label:  label,
			Report: r,
		}
	}

	// Deduplicate identical labels using filename stems or numeric suffixes.
	used := make(map[string]int, len(out))
	for i := range out {
		lbl := out[i].Label
		if counts[lbl] > 1 {
			if out[i].Path != "" {
				stem := strings.TrimSuffix(filepath.Base(out[i].Path), filepath.Ext(out[i].Path))
				if stem != "" && stem != lbl {
					lbl = stem
				}
			}
		}
		used[lbl]++
		if used[lbl] > 1 {
			lbl = fmt.Sprintf("%s #%d", lbl, used[lbl])
		}
		out[i].Label = lbl
	}

	return out
}

// RenderCompareMarkdown renders a side-by-side Markdown scorecard matrix across sandboxes.
func RenderCompareMarkdown(w io.Writer, items []NamedReport) error {
	fmt.Fprintln(w, "# Cagecheck Sandbox Comparison Matrix")
	fmt.Fprintln(w)

	// 1. Summary Table
	fmt.Fprint(w, "| Metric |")
	for _, it := range items {
		fmt.Fprintf(w, " %s |", escapeMD(it.Label))
	}
	fmt.Fprintln(w)

	fmt.Fprint(w, "|---|")
	for range items {
		fmt.Fprint(w, ":---:|")
	}
	fmt.Fprintln(w)

	writeMetricRow := func(metric string, fn func(r *probes.Report) string) {
		fmt.Fprintf(w, "| **%s** |", metric)
		for _, it := range items {
			fmt.Fprintf(w, " %s |", escapeMD(fn(it.Report)))
		}
		fmt.Fprintln(w)
	}

	writeMetricRow("Runtime", func(r *probes.Report) string { return "`" + r.Runtime.SandboxGuess + "`" })
	writeMetricRow("Score", func(r *probes.Report) string {
		return fmt.Sprintf("**%d%%** (%d/%d)", r.Summary.ScorePercent, r.Summary.Passed, r.Summary.Active)
	})
	writeMetricRow("Skipped", func(r *probes.Report) string { return fmt.Sprintf("%d", r.Summary.Skipped) })
	writeMetricRow("Critical Failures", func(r *probes.Report) string { return fmt.Sprintf("%d", r.Summary.BySeverity.Critical) })
	writeMetricRow("High Failures", func(r *probes.Report) string { return fmt.Sprintf("%d", r.Summary.BySeverity.High) })
	writeMetricRow("Medium Failures", func(r *probes.Report) string { return fmt.Sprintf("%d", r.Summary.BySeverity.Medium) })
	writeMetricRow("Gate Status", func(r *probes.Report) string {
		if r.PassedGate {
			return "PASS"
		}
		return "**FAIL**"
	})

	// 2. Category Breakdown Matrix
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Category Breakdown")
	fmt.Fprintln(w)
	fmt.Fprint(w, "| Category |")
	for _, it := range items {
		fmt.Fprintf(w, " %s |", escapeMD(it.Label))
	}
	fmt.Fprintln(w)
	fmt.Fprint(w, "|---|")
	for range items {
		fmt.Fprint(w, ":---:|")
	}
	fmt.Fprintln(w)

	for _, cat := range probes.AllCategories {
		fmt.Fprintf(w, "| %s |", probes.CategoryLabel(cat))
		for _, it := range items {
			cell := "-"
			for _, cs := range it.Report.Summary.ByCategory {
				if cs.Category == cat {
					cell = fmt.Sprintf("%d/%d", cs.Passed, cs.Active)
					if cs.Failed > 0 {
						cell = fmt.Sprintf("**%d/%d** (%d fail)", cs.Passed, cs.Active, cs.Failed)
					}
					break
				}
			}
			fmt.Fprintf(w, " %s |", cell)
		}
		fmt.Fprintln(w)
	}

	// 3. Per-Probe Comparison Matrix
	probeIDs, resultMaps, metaMap := buildProbeIndex(items)

	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Probe-by-Probe Matrix")
	fmt.Fprintln(w)
	fmt.Fprint(w, "| Probe | Cat | Sev |")
	for _, it := range items {
		fmt.Fprintf(w, " %s |", escapeMD(it.Label))
	}
	fmt.Fprintln(w)
	fmt.Fprint(w, "|---|---|---|")
	for range items {
		fmt.Fprint(w, ":---:|")
	}
	fmt.Fprintln(w)

	var diffs []string
	for _, id := range probeIDs {
		meta := metaMap[id]
		fmt.Fprintf(w, "| `%s` | `%s` | %s |", id, meta.Category, meta.Severity.Short())
		statuses := make(map[probes.Status]bool)
		for idx := range items {
			res, ok := resultMaps[idx][id]
			if !ok {
				fmt.Fprint(w, " - |")
				continue
			}
			statuses[res.Status] = true
			switch res.Status {
			case probes.StatusPass:
				fmt.Fprint(w, " PASS |")
			case probes.StatusFail:
				fmt.Fprint(w, " **FAIL** |")
			default:
				fmt.Fprint(w, " SKIP |")
			}
		}
		fmt.Fprintln(w)
		if len(statuses) > 1 {
			diffs = append(diffs, id)
		}
	}

	if len(diffs) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "## Key Differences (%d probes differ across sandboxes)\n\n", len(diffs))
		for _, id := range diffs {
			parts := make([]string, 0, len(items))
			for idx, it := range items {
				if res, ok := resultMaps[idx][id]; ok {
					parts = append(parts, fmt.Sprintf("%s=%s", it.Label, strings.ToUpper(string(res.Status))))
				}
			}
			fmt.Fprintf(w, "- `%s`: %s\n", id, strings.Join(parts, ", "))
		}
	}

	return nil
}

// RenderCompareTable writes a plain aligned ASCII/ANSI comparison matrix.
func RenderCompareTable(w io.Writer, items []NamedReport, color bool) error {
	c := ansi{enabled: color}

	colWidth := 16
	for _, it := range items {
		if len(it.Label)+2 > colWidth {
			colWidth = len(it.Label) + 2
		}
	}
	if colWidth > 28 {
		colWidth = 28
	}

	fmt.Fprintln(w, c.bold("CAGECHECK SANDBOX COMPARISON MATRIX"))
	fmt.Fprintln(w)

	fmt.Fprintf(w, "%-29s %-6s", c.bold("PROBE / METRIC"), c.bold("SEV"))
	for _, it := range items {
		fmt.Fprintf(w, " %-*s", colWidth, truncate(it.Label, colWidth))
	}
	fmt.Fprintln(w)

	// Score & summary rows
	fmt.Fprintf(w, "%-29s %-6s", "Score", "-")
	for _, it := range items {
		cell := fmt.Sprintf("%d%% (%d/%d)", it.Report.Summary.ScorePercent, it.Report.Summary.Passed, it.Report.Summary.Active)
		fmt.Fprintf(w, " %-*s", colWidth, cell)
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "%-29s %-6s", "Failures (CRIT/HIGH/MED)", "-")
	for _, it := range items {
		b := it.Report.Summary.BySeverity
		cell := fmt.Sprintf("%d/%d/%d", b.Critical, b.High, b.Medium)
		fmt.Fprintf(w, " %-*s", colWidth, cell)
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "%-29s %-6s", "Gate", "-")
	for _, it := range items {
		cell := "PASS"
		if !it.Report.PassedGate {
			cell = "FAIL"
		}
		fmt.Fprintf(w, " %-*s", colWidth, cell)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, strings.Repeat("-", 36+len(items)*(colWidth+1)))

	probeIDs, resultMaps, metaMap := buildProbeIndex(items)
	for _, id := range probeIDs {
		meta := metaMap[id]
		fmt.Fprintf(w, "%-29s %-6s", id, meta.Severity.Short())
		for idx := range items {
			res, ok := resultMaps[idx][id]
			if !ok {
				fmt.Fprintf(w, " %-*s", colWidth, "-")
				continue
			}
			raw := strings.ToUpper(string(res.Status))
			padded := fmt.Sprintf("%-*s", colWidth, raw)
			switch res.Status {
			case probes.StatusPass:
				fmt.Fprintf(w, " %s", c.green(padded))
			case probes.StatusFail:
				fmt.Fprintf(w, " %s", c.boldRed(padded))
			default:
				fmt.Fprintf(w, " %s", c.dim(padded))
			}
		}
		fmt.Fprintln(w)
	}

	return nil
}

func buildProbeIndex(items []NamedReport) ([]string, []map[string]probes.Result, map[string]probes.Result) {
	seen := make(map[string]bool)
	var ordered []string
	metaMap := make(map[string]probes.Result)
	resultMaps := make([]map[string]probes.Result, len(items))

	for i, it := range items {
		m := make(map[string]probes.Result, len(it.Report.Results))
		for _, res := range it.Report.Results {
			m[res.ID] = res
			if !seen[res.ID] {
				seen[res.ID] = true
				ordered = append(ordered, res.ID)
				metaMap[res.ID] = res
			}
		}
		resultMaps[i] = m
	}
	return ordered, resultMaps, metaMap
}
