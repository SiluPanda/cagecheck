package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/SiluPanda/cagecheck/internal/probes"
	cruntime "github.com/SiluPanda/cagecheck/internal/runtime"
)

// RenderOptions controls formatting output across table and markdown renderers.
type RenderOptions struct {
	Verbose     bool
	SummaryOnly bool
	Color       bool
}

func isSandboxedRuntime(rt cruntime.Info) bool {
	if rt.SeatbeltDetected || rt.Container != "" || len(rt.Mechanisms) > 0 {
		return true
	}
	if rt.Linux != nil && (rt.Linux.Seccomp > 0 || rt.Linux.Landlock || rt.Linux.NoNewPrivs) {
		return true
	}
	return false
}

type ansi struct {
	enabled bool
}

func (a ansi) wrap(code, s string) string {
	if !a.enabled {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (a ansi) bold(s string) string   { return a.wrap("1", s) }
func (a ansi) dim(s string) string    { return a.wrap("2", s) }
func (a ansi) red(s string) string    { return a.wrap("31", s) }
func (a ansi) boldRed(s string) string { return a.wrap("1;31", s) }
func (a ansi) yellow(s string) string { return a.wrap("33", s) }
func (a ansi) green(s string) string  { return a.wrap("32", s) }
func (a ansi) cyan(s string) string   { return a.wrap("36", s) }

func (a ansi) sevBadge(sev probes.Severity) string {
	tag := fmt.Sprintf("%-6s", fmt.Sprintf("[%s]", sev.Short()))
	switch sev {
	case probes.SeverityCritical:
		return a.boldRed(tag)
	case probes.SeverityHigh:
		return a.red(tag)
	case probes.SeverityMedium:
		return a.yellow(tag)
	default:
		return a.cyan(tag)
	}
}

func (a ansi) statusBadge(st probes.Status) string {
	switch st {
	case probes.StatusPass:
		return a.green("PASS")
	case probes.StatusFail:
		return a.boldRed("FAIL")
	default:
		return a.dim("SKIP")
	}
}

// RenderTable writes a crisp ANSI terminal scorecard to w.
func RenderTable(w io.Writer, r *probes.Report, opts RenderOptions) error {
	c := ansi{enabled: opts.Color}

	header := fmt.Sprintf("CAGECHECK v%s | Runtime: %s | %d/%d probes PASSED",
		r.Version, r.Runtime.SandboxGuess, r.Summary.Passed, r.Summary.Active)
	if r.Summary.Skipped > 0 {
		header += fmt.Sprintf(" (%d skipped)", r.Summary.Skipped)
	}
	fmt.Fprintln(w, c.bold(header))

	meta := fmt.Sprintf("Workspace: %s | Profile: %s | Fail-On: %s", r.Workspace, r.Profile, r.FailOn)
	if len(r.Runtime.Mechanisms) > 0 {
		meta += " | Mechanisms: " + strings.Join(r.Runtime.Mechanisms, ", ")
	}
	fmt.Fprintln(w, c.dim(meta))
	fmt.Fprintln(w)

	fmt.Fprintf(w, "%-19s %7s %6s %6s  %s\n",
		c.bold("CATEGORY"), c.bold("PASS"), c.bold("FAIL"), c.bold("SKIP"), c.bold("HIGHEST SEVERITY FAILURE"))

	for _, cs := range r.Summary.ByCategory {
		passRatio := fmt.Sprintf("%d/%d", cs.Passed, cs.Active)
		failStr := fmt.Sprintf("%d", cs.Failed)
		if cs.Failed > 0 {
			failStr = c.red(failStr)
		}
		highest := c.green("all clear")
		if cs.HighestFailure != nil {
			hf := cs.HighestFailure
			highest = fmt.Sprintf("%s %s: %s", c.sevBadge(hf.Severity), hf.ID, truncate(hf.Summary, 74))
		} else if cs.Active == 0 && cs.Skipped > 0 {
			highest = c.dim("all skipped")
		}
		fmt.Fprintf(w, "%-19s %7s %6s %6d  %s\n",
			cs.Label, passRatio, failStr, cs.Skipped, highest)
	}

	// Detailed failure section sorted by severity descending.
	var failures []probes.Result
	for _, res := range r.Results {
		if res.Status == probes.StatusFail {
			failures = append(failures, res)
		}
	}
	sort.SliceStable(failures, func(i, j int) bool {
		return failures[i].Severity.Rank() > failures[j].Severity.Rank()
	})

	if len(failures) > 0 && !opts.SummaryOnly {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "%s\n", c.bold(fmt.Sprintf("FAILURES (%d):", len(failures))))
		for _, f := range failures {
			fmt.Fprintf(w, "  %s %-29s %s\n", c.sevBadge(f.Severity), c.bold(f.ID), f.Summary)
			if opts.Verbose && f.Detail != "" {
				fmt.Fprintf(w, "         %s %s\n", c.dim("Detail:"), f.Detail)
			}
			if f.Remediation != "" {
				fmt.Fprintf(w, "         %s %s\n", c.dim("Fix:"), f.Remediation)
			}
		}
	}

	if opts.Verbose {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "%s\n", c.bold(fmt.Sprintf("ALL PROBES (%d):", len(r.Results))))
		for _, res := range r.Results {
			fmt.Fprintf(w, "  %-4s %-6s %-29s %s %s\n",
				c.statusBadge(res.Status),
				c.sevBadge(res.Severity),
				res.ID,
				res.Summary,
				c.dim(fmt.Sprintf("(%dms)", res.DurationMs)),
			)
		}
	}

	fmt.Fprintln(w)
	if !isSandboxedRuntime(r.Runtime) && r.Summary.Failed > 0 {
		fmt.Fprintln(w, c.dim("Note: Bare host baseline (no sandbox detected). Findings show host exposure if an agent runs unconfined here."))
	}
	gateLabel := c.green("PASS (exit 0)")
	if !r.PassedGate {
		gateLabel = c.boldRed("FAIL (exit 1)")
	}
	fmt.Fprintf(w, "Score: %s (%d CRITICAL, %d HIGH, %d MED) - %s\n",
		c.bold(fmt.Sprintf("%d%%", r.Summary.ScorePercent)),
		r.Summary.BySeverity.Critical,
		r.Summary.BySeverity.High,
		r.Summary.BySeverity.Medium,
		gateLabel,
	)
	return nil
}

// RenderCatalogTable prints the human-readable probe catalog for `cagecheck list`.
func RenderCatalogTable(w io.Writer, list []probes.Probe, goos string, color bool) error {
	c := ansi{enabled: color}
	fmt.Fprintf(w, "%s\n\n", c.bold(fmt.Sprintf("CAGECHECK PROBE CATALOG (%d probes)", len(list))))
	fmt.Fprintf(w, "%-29s %-8s %-6s %-13s %s\n",
		c.bold("PROBE ID"), c.bold("CAT"), c.bold("SEV"), c.bold("PLATFORMS"), c.bold("THREAT RATIONALE"))
	for _, p := range list {
		sev := p.EffectiveSeverity(goos)
		fmt.Fprintf(w, "%-29s %-8s %-6s %-13s %s\n",
			p.ID, p.Category, sev.Short(), p.Platforms, p.Threat)
	}
	return nil
}

func truncate(s string, max int) string {
	if max <= 3 || len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
