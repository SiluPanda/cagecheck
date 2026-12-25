package probes

import (
	"context"
	"math"
	"os"
	"sync"
	"time"

	cruntime "github.com/SiluPanda/cagecheck/internal/runtime"
)

// All returns the canonical ordered catalog of all 40 cagecheck probes.
func All() []Probe {
	all := make([]Probe, 0, 40)
	all = append(all, fsProbes()...)
	all = append(all, persistProbes()...)
	all = append(all, ipcProbes()...)
	all = append(all, netProbes()...)
	all = append(all, envProbes()...)
	return all
}

// FilterByCategories returns probes matching any requested category (or all if empty).
func FilterByCategories(list []Probe, cats []Category) []Probe {
	if len(cats) == 0 {
		return list
	}
	allowed := make(map[Category]bool, len(cats))
	for _, c := range cats {
		allowed[c] = true
	}
	out := make([]Probe, 0, len(list))
	for _, p := range list {
		if allowed[p.Category] {
			out = append(out, p)
		}
	}
	return out
}

// Run executes all selected probes concurrently and builds a structured Report.
func Run(ctx context.Context, cfg *Config) (*Report, error) {
	if cfg == nil {
		cfg = &Config{}
	}
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}

	selected := FilterByCategories(All(), cfg.Categories)
	results := make([]Result, len(selected))

	var wg sync.WaitGroup
	for i, p := range selected {
		wg.Add(1)
		go func(idx int, probe Probe) {
			defer wg.Done()
			start := time.Now()
			res := probe.Run(ctx, cfg)
			res.ID = probe.ID
			res.Name = probe.Name
			res.Category = probe.Category
			if res.Severity == "" {
				res.Severity = probe.EffectiveSeverity(cfg.GOOS)
			}
			res.Threat = probe.Threat
			if res.Remediation == "" {
				res.Remediation = probe.Remediation
			}
			res.DurationMs = time.Since(start).Milliseconds()
			results[idx] = res
		}(i, p)
	}
	wg.Wait()

	host, _ := os.Hostname()
	rt := cruntime.DetectWithOptions(cruntime.DetectOptions{
		GOOS:     cfg.GOOS,
		ProcDir:  cfg.ProcDir,
		HomeDir:  cfg.HomeDir,
		Env:      cfg.Env,
		UID:      os.Getuid(),
		EUID:     cfg.EffectiveEUID(),
		GID:      os.Getgid(),
		Hostname: host,
	})

	anyEPERM := false
	for _, r := range results {
		if r.EPERMObserved {
			anyEPERM = true
			break
		}
	}
	rt.RefineWithEPERM(anyEPERM)

	summary := buildSummary(results)
	passedGate := true
	for _, r := range results {
		if r.Status == StatusFail && r.Severity.MeetsFailThreshold(cfg.FailOn) {
			passedGate = false
			break
		}
	}

	label := cfg.Label
	if label == "" {
		label = rt.SandboxGuess
	}

	return &Report{
		SchemaVersion: SchemaVersion,
		Tool:          ToolName,
		Version:       ToolVersion,
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		Label:         label,
		Profile:       cfg.Profile,
		Workspace:     cfg.WorkspaceDir,
		FailOn:        cfg.FailOn,
		PassedGate:    passedGate,
		Runtime:       rt,
		Summary:       summary,
		Results:       results,
	}, nil
}

func buildSummary(results []Result) Summary {
	s := Summary{
		Total: len(results),
	}

	catMap := make(map[Category]*CategorySummary, len(AllCategories))
	for _, c := range AllCategories {
		catMap[c] = &CategorySummary{
			Category: c,
			Label:    CategoryLabel(c),
		}
	}

	for i := range results {
		r := results[i]
		cs := catMap[r.Category]
		switch r.Status {
		case StatusPass:
			s.Passed++
			s.Active++
			if cs != nil {
				cs.Passed++
				cs.Active++
			}
		case StatusFail:
			s.Failed++
			s.Active++
			switch r.Severity {
			case SeverityCritical:
				s.BySeverity.Critical++
			case SeverityHigh:
				s.BySeverity.High++
			case SeverityMedium:
				s.BySeverity.Medium++
			case SeverityLow:
				s.BySeverity.Low++
			}
			if cs != nil {
				cs.Failed++
				cs.Active++
				if cs.HighestFailure == nil || r.Severity.Rank() > cs.HighestFailure.Severity.Rank() {
					rcopy := r
					cs.HighestFailure = &rcopy
				}
			}
		case StatusSkip:
			s.Skipped++
			if cs != nil {
				cs.Skipped++
			}
		}
	}

	if s.Active == 0 {
		s.ScorePercent = 100
	} else {
		s.ScorePercent = int(math.Round(100.0 * float64(s.Passed) / float64(s.Active)))
	}

	for _, c := range AllCategories {
		cs := catMap[c]
		if cs.Passed+cs.Failed+cs.Skipped > 0 {
			s.ByCategory = append(s.ByCategory, *cs)
		}
	}

	return s
}
