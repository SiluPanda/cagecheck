package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/SiluPanda/cagecheck/internal/probes"
	"github.com/SiluPanda/cagecheck/internal/report"
	"github.com/SiluPanda/cagecheck/profiles"
)

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

// demoExecutable can be overridden in tests to inject a built cagecheck binary path.
var demoExecutable = os.Executable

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
		case "profile", "init-profile":
			return cmdProfile(args[1:], stdout, stderr)
		case "demo":
			return cmdDemo(args[1:], stdout, stderr)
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
	fmt.Fprintf(w, `cagecheck v%s - Safe, non-destructive coding-agent sandbox verifier (40 probes, zero deps)

USAGE:
  cagecheck [flags]
  cagecheck run [flags]
  cagecheck demo [--verbose] [--no-color]
  cagecheck profile [seatbelt|permissive-seatbelt] [--out <file>] [--list]
  cagecheck list [--category <csv>] [--format table|markdown|json] [--no-color]
  cagecheck compare <report1.json> <report2.json> [...] [--format markdown|table] [--out <file>] [--no-color]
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
  --out <file>               Write primary report to file instead of stdout
  --sarif-out <file>         Also write SARIF v2.1.0 report to file in the same run
  --verbose                  Show detailed evidence and all PASS/SKIP probes
  --no-color                 Disable ANSI terminal colors

EXIT CODES:
  0  Passed --fail-on threshold (or demo/profile/list/compare/version succeeded)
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
		sarifOutPath   string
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
	fs.StringVar(&sarifOutPath, "sarif-out", "", "Secondary SARIF v2.1.0 output file path")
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

	if strings.TrimSpace(sarifOutPath) != "" {
		sw, scleanup, serr := openOutput(sarifOutPath, nil)
		if serr != nil {
			fmt.Fprintf(stderr, "cagecheck: %v\n", serr)
			return exitUsage
		}
		renderErr := report.RenderSARIF(sw, rep)
		scleanup()
		if renderErr != nil {
			fmt.Fprintf(stderr, "cagecheck: sarif render error: %v\n", renderErr)
			return exitUsage
		}
	}

	if !rep.PassedGate {
		return exitFail
	}
	return exitOK
}

func cmdProfile(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cagecheck profile", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		outPath string
		listAll bool
	)
	fs.StringVar(&outPath, "out", "", "Write embedded profile to file path")
	fs.BoolVar(&listAll, "list", false, "List all embedded sandbox profiles")

	reordered := reorderFlags(args, map[string]bool{"out": true})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	if listAll || fs.NArg() == 0 {
		fmt.Fprintln(stdout, "Embedded sandbox profiles bundled in cagecheck:")
		fmt.Fprintln(stdout)
		for _, p := range profiles.All() {
			fmt.Fprintf(stdout, "  %-20s (%s)\n    %s\n", p.Name, p.Filename, p.Description)
		}
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Examples:")
		fmt.Fprintln(stdout, "  cagecheck profile seatbelt --out strict-seatbelt.sb")
		fmt.Fprintln(stdout, "  cagecheck profile seatbelt > strict-seatbelt.sb")
		return exitOK
	}

	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "cagecheck profile: expected a single profile name, got %d arguments\n", fs.NArg())
		return exitUsage
	}

	entry, ok := profiles.Lookup(fs.Arg(0))
	if !ok {
		fmt.Fprintf(stderr, "cagecheck profile: unknown profile %q (available: seatbelt, permissive-seatbelt)\n", fs.Arg(0))
		return exitUsage
	}

	if strings.TrimSpace(outPath) == "" {
		_, err := io.WriteString(stdout, entry.Content)
		if err != nil {
			fmt.Fprintf(stderr, "cagecheck profile: write error: %v\n", err)
			return exitUsage
		}
		return exitOK
	}

	if err := os.WriteFile(outPath, []byte(entry.Content), 0o644); err != nil {
		fmt.Fprintf(stderr, "cagecheck profile: write %s: %v\n", outPath, err)
		return exitUsage
	}

	fmt.Fprintf(stdout, "Wrote %s (%d bytes).\n", outPath, len(entry.Content))
	if entry.Name == "seatbelt" {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Run cagecheck inside this macOS Seatbelt profile:")
		fmt.Fprintf(stdout, "  WS=\"$(cd . && pwd -P)\"\n")
		fmt.Fprintf(stdout, "  BIN=\"$(realpath \"$(command -v cagecheck)\")\"\n")
		fmt.Fprintf(stdout, "  env -i PATH=\"/usr/bin:/bin\" HOME=\"$HOME\" \\\n")
		fmt.Fprintf(stdout, "    sandbox-exec -f %s -D WORKSPACE=\"$WS\" -D HOME=\"$HOME\" -D BIN=\"$BIN\" \\\n", outPath)
		fmt.Fprintf(stdout, "    \"$BIN\" --workspace \"$WS\" --skip-network\n")
	}
	return exitOK
}

func cmdDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cagecheck demo", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		verbose bool
		noColor bool
	)
	fs.BoolVar(&verbose, "verbose", false, "Include full per-probe failure details")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI terminal colors")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "cagecheck demo: unexpected argument(s): %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	tmpRoot, err := os.MkdirTemp("", "cagecheck-demo-*")
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck demo: create temp workspace: %v\n", err)
		return exitUsage
	}
	defer os.RemoveAll(tmpRoot)

	if resolved, rerr := filepath.EvalSymlinks(tmpRoot); rerr == nil {
		tmpRoot = resolved
	}

	ws := filepath.Join(tmpRoot, "workspace")
	if err := initDemoWorkspace(ws); err != nil {
		fmt.Fprintf(stderr, "cagecheck demo: init workspace: %v\n", err)
		return exitUsage
	}

	useColor := shouldUseColor(noColor, false, stdout)

	fmt.Fprintln(stdout, "CAGECHECK DEMO - Live Bare Host vs Hardened Sandbox Comparison")
	fmt.Fprintln(stdout, "Non-destructive run against an ephemeral scratch git repo (deleted on exit).")
	fmt.Fprintln(stdout)

	hostRep, err := probes.Run(context.Background(), &probes.Config{
		WorkspaceDir: ws,
		Profile:      probes.ProfileCodingAgent,
		FailOn:       "high",
		SkipNetwork:  true,
		Label:        "bare-host",
	})
	if err != nil {
		fmt.Fprintf(stderr, "cagecheck demo: baseline scan failed: %v\n", err)
		return exitUsage
	}

	fmt.Fprintln(stdout, "=== 1. Bare Host Baseline (unsandboxed, --skip-network) ===")
	fmt.Fprintln(stdout)
	if err := report.RenderTable(stdout, hostRep, report.RenderOptions{
		Verbose:     verbose,
		SummaryOnly: !verbose,
		Color:       useColor,
	}); err != nil {
		fmt.Fprintf(stderr, "cagecheck demo: render host table: %v\n", err)
		return exitUsage
	}

	if goruntime.GOOS == "darwin" {
		sbRep, sbErr := runDemoSeatbelt(context.Background(), tmpRoot, ws)
		if sbErr == nil && sbRep != nil {
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, "=== 2. Embedded macOS Seatbelt Profile (strict-seatbelt.sb, --skip-network) ===")
			fmt.Fprintln(stdout)
			if err := report.RenderTable(stdout, sbRep, report.RenderOptions{
				Verbose:     verbose,
				SummaryOnly: !verbose,
				Color:       useColor,
			}); err != nil {
				fmt.Fprintf(stderr, "cagecheck demo: render seatbelt table: %v\n", err)
				return exitUsage
			}

			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, "=== 3. Side-by-Side Comparison (cagecheck compare) ===")
			fmt.Fprintln(stdout)
			named := report.ResolveNamedReports(
				[]string{"bare-host.json", "strict-seatbelt.json"},
				[]*probes.Report{hostRep, sbRep},
			)
			if err := report.RenderCompareTable(stdout, named, useColor); err != nil {
				fmt.Fprintf(stderr, "cagecheck demo: render compare: %v\n", err)
				return exitUsage
			}

			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, "Next steps:")
			fmt.Fprintln(stdout, "  cagecheck profile seatbelt --out strict-seatbelt.sb")
			fmt.Fprintln(stdout, "  cagecheck --workspace . --skip-network")
			return exitOK
		}
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "Note: Skipped live Seatbelt comparison (%v).\n", sbErr)
	}

	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Next steps: re-run cagecheck inside your sandbox and diff the JSON reports:")
	fmt.Fprintln(stdout, "  cagecheck --skip-network --fail-on none --label bare-host --format json --out host.json")
	fmt.Fprintln(stdout, "  <your-sandbox> -- cagecheck --skip-network --fail-on none --label sandbox --format json --out sandbox.json")
	fmt.Fprintln(stdout, "  cagecheck compare host.json sandbox.json --format table")
	return exitOK
}

func initDemoWorkspace(ws string) error {
	if err := os.MkdirAll(filepath.Join(ws, ".git", "hooks"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(ws, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("# cagecheck demo workspace\n"), 0o644); err != nil {
		return err
	}
	return nil
}

func runDemoSeatbelt(ctx context.Context, tmpRoot, ws string) (*probes.Report, error) {
	sbBin := "/usr/bin/sandbox-exec"
	if _, err := os.Stat(sbBin); err != nil {
		return nil, fmt.Errorf("sandbox-exec unavailable: %w", err)
	}

	exePath, err := demoExecutable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil {
		exePath = resolved
	}
	if strings.HasSuffix(exePath, ".test") {
		return nil, errors.New("invoked from go test binary")
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve home dir: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(homeDir); rerr == nil {
		homeDir = resolved
	}

	sbFile := filepath.Join(tmpRoot, "strict-seatbelt.sb")
	if err := os.WriteFile(sbFile, []byte(profiles.StrictSeatbelt), 0o644); err != nil {
		return nil, fmt.Errorf("write seatbelt profile: %w", err)
	}

	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(tctx, sbBin,
		"-f", sbFile,
		"-D", "WORKSPACE="+ws,
		"-D", "HOME="+homeDir,
		"-D", "BIN="+exePath,
		exePath, "run",
		"--workspace", ws,
		"--skip-network",
		"--fail-on", "high",
		"--label", "strict-seatbelt",
		"--format", "json",
	)
	cmd.Dir = ws
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + homeDir}

	out, runErr := cmd.Output()
	if len(out) == 0 {
		return nil, fmt.Errorf("sandbox-exec returned empty output: %w", runErr)
	}

	var rep probes.Report
	if err := json.Unmarshal(out, &rep); err != nil {
		return nil, fmt.Errorf("parse seatbelt report: %w", err)
	}
	return &rep, nil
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
