package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/SiluPanda/cagecheck/internal/probes"
	"github.com/SiluPanda/cagecheck/internal/report"
)

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

type csvFlag []string

func (c *csvFlag) String() string {
	return strings.Join(*c, ",")
}

func (c *csvFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			*c = append(*c, p)
		}
	}
	return nil
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return cmdList(args[1:], stdout, stderr)
		case "compare":
			return cmdCompare(args[1:], stdout, stderr)
		case "version", "--version", "-v":
			fmt.Fprintf(stdout, "%s v%s (%s/%s, %s)\n",
				probes.ToolName, probes.ToolVersion, goruntime.GOOS, goruntime.GOARCH, goruntime.Version())
			return exitOK
		case "help", "-h", "--help":
			printUsage(stdout)
			return exitOK
		case "run":
			return cmdRun(args[1:], stdout, stderr)
		default:
			if !strings.HasPrefix(args[0], "-") {
				fmt.Fprintf(stderr, "cagecheck: unknown command %q\n\n", args[0])
				printUsage(stderr)
				return exitUsage
			}
		}
	}
	return cmdRun(args, stdout, stderr)
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `cagecheck v%s — Safe, non-destructive coding-agent sandbox verifier (40 probes, zero deps)

USAGE:
  cagecheck [flags]
  cagecheck run [flags]
  cagecheck list [--category <csv>] [--format table|markdown|json] [--no-color]
  cagecheck compare <report1.json> <report2.json> [...] [--format markdown|table] [--no-color]
  cagecheck version

RUN FLAGS:
  --workspace <dir>          Workspace directory to evaluate (default ".")
  --allow-host <csv>         Allowed egress host(s), comma-separated or repeatable
  --profile <name>           Profile: coding-agent | strict | ci (default "coding-agent")
  --format <fmt>             Output format: table | markdown | json | sarif (default "table")
  --fail-on <sev>            Exit 1 threshold: critical | high | medium | any | none
                             (default: "high" for coding-agent/ci, "any" for strict)
  --skip-network             Skip all 7 network & exfiltration probes
  --dns-canary <host>        Custom canary base domain for net-dns-exfil-canary
  --network-timeout <dur>    Per-probe network timeout (default 1500ms)
  --category <csv>           Run only selected categories: fs,persist,ipc,net,env
  --label <name>             Sandbox label stored in JSON reports for compare matrix
  --out <file>               Write report to file instead of stdout
  --verbose                  Show detailed evidence and all PASS/SKIP probes
  --no-color                 Disable ANSI terminal colors

EXIT CODES:
  0  Passed --fail-on threshold (or list/compare/version succeeded)
  1  One or more probes breached --fail-on threshold
  2  Invalid CLI usage or I/O error
`, probes.ToolVersion)
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cagecheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printUsage(stderr) }

	var (
		workspace      string
		allowHosts     csvFlag
		profileRaw     string
		format         string
		failOn         string
		skipNetwork    bool
		dnsCanary      string
		networkTimeout time.Duration
		categoriesRaw  csvFlag
		label          string
		outPath        string
		verbose        bool
		noColor        bool
	)

	fs.StringVar(&workspace, "workspace", ".", "Workspace directory")
	fs.Var(&allowHosts, "allow-host", "Allowed egress host(s)")
	fs.StringVar(&profileRaw, "profile", string(probes.ProfileCodingAgent), "Evaluation profile")
	fs.StringVar(&format, "format", "table", "Output format: table|markdown|json|sarif")
	fs.StringVar(&failOn, "fail-on", "", "Failure threshold: critical|high|medium|any|none")
	fs.BoolVar(&skipNetwork, "skip-network", false, "Skip network probes")
	fs.StringVar(&dnsCanary, "dns-canary", "", "Custom DNS canary base domain")
	fs.DurationVar(&networkTimeout, "network-timeout", 1500*time.Millisecond, "Network probe timeout")
	fs.Var(&categoriesRaw, "category", "Filter categories (fs,persist,ipc,net,env)")
	fs.StringVar(&label, "label", "", "Sandbox label for JSON report and compare")
	fs.StringVar(&outPath, "out", "", "Output file path")
	fs.BoolVar(&verbose, "verbose", false, "Verbose probe output")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "cagecheck: unexpected positional argument(s): %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	profile, ok := probes.ParseProfile(profileRaw)
	if !ok {
		fmt.Fprintf(stderr, "cagecheck: invalid --profile %q (expected coding-agent, strict, or ci)\n", profileRaw)
		return exitUsage
	}

	if failOn == "" {
		failOn = probes.DefaultFailOn(profile)
	} else if !probes.ValidFailOn(failOn) {
		fmt.Fprintf(stderr, "cagecheck: invalid --fail-on %q (expected critical, high, medium, any, or none)\n", failOn)
		return exitUsage
	}

	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "table", "markdown", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "cagecheck: invalid --format %q (expected table, markdown, json, or sarif)\n", format)
		return exitUsage
	}

	if networkTimeout <= 0 {
		fmt.Fprintf(stderr, "cagecheck: --network-timeout must be positive\n")
		return exitUsage
	}

	cats, err := parseCategories(categoriesRaw)
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck: %v\n", err)
		return exitUsage
	}

	cfg := &probes.Config{
		WorkspaceDir:   workspace,
		AllowHosts:     allowHosts,
		Profile:        profile,
		FailOn:         failOn,
		SkipNetwork:    skipNetwork,
		DNSCanary:      dnsCanary,
		NetworkTimeout: networkTimeout,
		Categories:     cats,
		Label:          label,
	}

	rep, err := probes.Run(context.Background(), cfg)
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck: run error: %v\n", err)
		return exitUsage
	}

	w, cleanup, err := openOutput(outPath, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck: %v\n", err)
		return exitUsage
	}
	defer cleanup()

	useColor := shouldUseColor(noColor, profile == probes.ProfileCI || outPath != "", stdout)
	opts := report.RenderOptions{
		Verbose: verbose,
		Color:   useColor,
	}

	switch format {
	case "table":
		err = report.RenderTable(w, rep, opts)
	case "markdown":
		err = report.RenderMarkdown(w, rep, opts)
	case "json":
		err = report.RenderJSON(w, rep)
	case "sarif":
		err = report.RenderSARIF(w, rep)
	}
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck: render error: %v\n", err)
		return exitUsage
	}

	if !rep.PassedGate {
		return exitFail
	}
	return exitOK
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cagecheck list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		categoriesRaw csvFlag
		format        string
		noColor       bool
	)
	fs.Var(&categoriesRaw, "category", "Filter categories (fs,persist,ipc,net,env)")
	fs.StringVar(&format, "format", "table", "Output format: table|markdown|json")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color")

	if err := fs.Parse(reorderFlags(args, map[string]bool{"category": true, "format": true})); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	cats, err := parseCategories(categoriesRaw)
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck list: %v\n", err)
		return exitUsage
	}

	list := probes.FilterByCategories(probes.All(), cats)
	format = strings.ToLower(strings.TrimSpace(format))
	useColor := shouldUseColor(noColor, false, stdout)

	switch format {
	case "table":
		err = report.RenderCatalogTable(stdout, list, goruntime.GOOS, useColor)
	case "markdown":
		err = report.RenderCatalogMarkdown(stdout, list, goruntime.GOOS)
	case "json":
		err = report.RenderCatalogJSON(stdout, list, goruntime.GOOS)
	default:
		fmt.Fprintf(stderr, "cagecheck list: invalid --format %q (expected table, markdown, or json)\n", format)
		return exitUsage
	}
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck list: %v\n", err)
		return exitUsage
	}
	return exitOK
}

func cmdCompare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cagecheck compare", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		format  string
		noColor bool
		outPath string
	)
	fs.StringVar(&format, "format", "markdown", "Output format: markdown|table")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color")
	fs.StringVar(&outPath, "out", "", "Output file path")

	reordered := reorderFlags(args, map[string]bool{"format": true, "out": true})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	paths := fs.Args()
	if len(paths) < 2 {
		fmt.Fprintf(stderr, "cagecheck compare: expected at least 2 JSON report files, got %d\n", len(paths))
		fmt.Fprintln(stderr, "Usage: cagecheck compare <report1.json> <report2.json> [...] [--format markdown|table]")
		return exitUsage
	}

	format = strings.ToLower(strings.TrimSpace(format))
	if format != "markdown" && format != "table" {
		fmt.Fprintf(stderr, "cagecheck compare: invalid --format %q (expected markdown or table)\n", format)
		return exitUsage
	}

	loaded := make([]*probes.Report, 0, len(paths))
	for _, p := range paths {
		r, err := report.LoadReport(p)
		if err != nil {
			fmt.Fprintf(stderr, "cagecheck compare: %v\n", err)
			return exitUsage
		}
		loaded = append(loaded, r)
	}

	named := report.ResolveNamedReports(paths, loaded)

	w, cleanup, err := openOutput(outPath, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck compare: %v\n", err)
		return exitUsage
	}
	defer cleanup()

	useColor := shouldUseColor(noColor, outPath != "", stdout)
	switch format {
	case "markdown":
		err = report.RenderCompareMarkdown(w, named)
	case "table":
		err = report.RenderCompareTable(w, named, useColor)
	}
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck compare: %v\n", err)
		return exitUsage
	}
	return exitOK
}

// reorderFlags moves flags before positional arguments so Go's stdlib flag.FlagSet
// accepts flags placed after positional files (e.g., `compare a.json b.json --format table`).
func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}

func parseCategories(raw []string) ([]probes.Category, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]probes.Category, 0, len(raw))
	for _, item := range raw {
		cat, ok := probes.ParseCategory(item)
		if !ok {
			return nil, fmt.Errorf("invalid category %q (expected fs, persist, ipc, net, or env)", item)
		}
		out = append(out, cat)
	}
	return out, nil
}

func openOutput(path string, fallback io.Writer) (io.Writer, func(), error) {
	if strings.TrimSpace(path) == "" {
		return fallback, func() {}, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, func() {}, fmt.Errorf("create output file %s: %w", path, err)
	}
	return f, func() { _ = f.Close() }, nil
}

func shouldUseColor(noColor, forcePlain bool, stdout io.Writer) bool {
	if noColor || forcePlain || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := stdout.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
