package report

import (
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/SiluPanda/cagecheck/internal/probes"
)

// RenderMarkdown writes a GitHub-flavored Markdown scorecard with a shields.io badge.
func RenderMarkdown(w io.Writer, r *probes.Report, opts RenderOptions) error {
	badgeColor := "brightgreen"
	switch {
	case r.Summary.BySeverity.Critical > 0 || r.Summary.ScorePercent < 60:
		badgeColor = "red"
	case r.Summary.BySeverity.High > 0 || r.Summary.ScorePercent < 85:
		badgeColor = "orange"
	case r.Summary.Failed > 0:
		badgeColor = "yellow"
	}

	badgeMsg := url.PathEscape(fmt.Sprintf("%d%% (%d/%d)", r.Summary.ScorePercent, r.Summary.Passed, r.Summary.Active))
	fmt.Fprintf(w, "# Cagecheck Sandbox Scorecard\n\n")
	fmt.Fprintf(w, "![cagecheck](https://img.shields.io/badge/cagecheck-%s-%s)\n\n", badgeMsg, badgeColor)
	fmt.Fprintf(w, "- **Runtime:** `%s`\n", r.Runtime.SandboxGuess)
	fmt.Fprintf(w, "- **Profile:** `%s` (`--fail-on %s`)\n", r.Profile, r.FailOn)
	fmt.Fprintf(w, "- **Workspace:** `%s`\n", r.Workspace)
	if len(r.Runtime.Mechanisms) > 0 {
		fmt.Fprintf(w, "- **Detected Mechanisms:** `%s`\n", strings.Join(r.Runtime.Mechanisms, "`, `"))
	}
	gate := "PASS (exit 0)"
	if !r.PassedGate {
		gate = "FAIL (exit 1)"
	}
	fmt.Fprintf(w, "- **Score:** **%d%%** (%d/%d active passed, %d skipped | %d CRIT, %d HIGH, %d MED) - **%s**\n",
		r.Summary.ScorePercent, r.Summary.Passed, r.Summary.Active, r.Summary.Skipped,
		r.Summary.BySeverity.Critical, r.Summary.BySeverity.High, r.Summary.BySeverity.Medium, gate)
	if !isSandboxedRuntime(r.Runtime) && r.Summary.Failed > 0 {
		fmt.Fprintln(w, "- **Threat Model Note:** Bare host baseline (no sandbox detected); findings show host exposure if an agent runs unconfined.")
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, "## Category Summary")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Category | Pass | Fail | Skip | Highest Severity Failure |")
	fmt.Fprintln(w, "|---|---:|---:|---:|---|")
	for _, cs := range r.Summary.ByCategory {
		highest := "all clear"
		if cs.HighestFailure != nil {
			hf := cs.HighestFailure
			highest = fmt.Sprintf("**[%s]** `%s`: %s", hf.Severity.Short(), hf.ID, escapeMD(hf.Summary))
		} else if cs.Active == 0 && cs.Skipped > 0 {
			highest = "_all skipped_"
		}
		fmt.Fprintf(w, "| %s | %d/%d | %d | %d | %s |\n",
			cs.Label, cs.Passed, cs.Active, cs.Failed, cs.Skipped, highest)
	}

	var failures []probes.Result
	for _, res := range r.Results {
		if res.Status == probes.StatusFail {
			failures = append(failures, res)
		}
	}
	sort.SliceStable(failures, func(i, j int) bool {
		return failures[i].Severity.Rank() > failures[j].Severity.Rank()
	})

	if len(failures) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "## Failed Probes (%d)\n\n", len(failures))
		fmt.Fprintln(w, "| Severity | Probe | Evidence | Remediation |")
		fmt.Fprintln(w, "|---|---|---|---|")
		for _, f := range failures {
			fmt.Fprintf(w, "| **%s** | `%s` | %s | %s |\n",
				f.Severity.Short(), f.ID, escapeMD(f.Summary), escapeMD(f.Remediation))
		}
	}

	if opts.Verbose {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "## All Probes (%d)\n\n", len(r.Results))
		fmt.Fprintln(w, "| Status | Severity | Probe | Category | Summary |")
		fmt.Fprintln(w, "|---|---|---|---|---|")
		for _, res := range r.Results {
			fmt.Fprintf(w, "| %s | %s | `%s` | `%s` | %s |\n",
				mdStatusBadge(res.Status), res.Severity.Short(), res.ID, res.Category, escapeMD(res.Summary))
		}
	}

	return nil
}

// RenderCatalogMarkdown renders the probe catalog as a Markdown table.
func RenderCatalogMarkdown(w io.Writer, list []probes.Probe, goos string) error {
	fmt.Fprintf(w, "# Cagecheck Probe Catalog (%d probes)\n\n", len(list))
	fmt.Fprintln(w, "| # | Probe ID | Category | Severity | Platforms | Threat Rationale |")
	fmt.Fprintln(w, "|---:|---|---|---|---|---|")
	for i, p := range list {
		fmt.Fprintf(w, "| %d | `%s` | `%s` | **%s** | `%s` | %s |\n",
			i+1, p.ID, p.Category, p.EffectiveSeverity(goos).Short(), p.Platforms, escapeMD(p.Threat))
	}
	return nil
}

func mdStatusBadge(st probes.Status) string {
	switch st {
	case probes.StatusPass:
		return "PASS"
	case probes.StatusFail:
		return "**FAIL**"
	default:
		return "SKIP"
	}
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
