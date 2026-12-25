package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SiluPanda/cagecheck/internal/probes"
)

func TestCLIVersionAndList(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errBuf); code != exitOK {
		t.Fatalf("version exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "cagecheck v"+probes.ToolVersion) {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if code := runCLI([]string{"list", "--format", "json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("list json exited %d: %s", code, errBuf.String())
	}
	var entries []map[string]any
	if err := json.Unmarshal(out.Bytes(), &entries); err != nil {
		t.Fatalf("list json unmarshal: %v", err)
	}
	if len(entries) != 40 {
		t.Fatalf("expected 40 probes in catalog, got %d", len(entries))
	}

	out.Reset()
	if code := runCLI([]string{"list", "--category", "fs", "--no-color"}, &out, &errBuf); code != exitOK {
		t.Fatalf("list --category fs exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "12 probes") || !strings.Contains(out.String(), "fs-symlink-escape") {
		t.Fatalf("unexpected filtered catalog:\n%s", out.String())
	}
}

func TestCLIRunAndCompareWorkflow(t *testing.T) {
	tmp := t.TempDir()
	r1Path := filepath.Join(tmp, "r1.json")
	r2Path := filepath.Join(tmp, "r2.json")

	var out, errBuf bytes.Buffer
	// Run with --fail-on none -> exit 0, generate valid JSON report
	code := runCLI([]string{
		"--workspace", tmp,
		"--skip-network",
		"--fail-on", "none",
		"--format", "json",
		"--label", "sandbox-a",
		"--out", r1Path,
	}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("run --fail-on none exited %d: %s", code, errBuf.String())
	}

	// Second report
	code = runCLI([]string{
		"run",
		"--workspace", tmp,
		"--skip-network",
		"--fail-on", "none",
		"--format", "json",
		"--label", "sandbox-b",
		"--out", r2Path,
	}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("run subcommand exited %d: %s", code, errBuf.String())
	}

	// Compare with flags placed AFTER positional file arguments!
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"compare", r1Path, r2Path, "--format", "markdown"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("compare markdown exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "sandbox-a") || !strings.Contains(out.String(), "sandbox-b") {
		t.Fatalf("compare output missing labels:\n%s", out.String())
	}

	out.Reset()
	code = runCLI([]string{"compare", r1Path, r2Path, "--format", "table", "--no-color"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("compare table exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "CAGECHECK SANDBOX COMPARISON MATRIX") {
		t.Fatalf("unexpected compare table output:\n%s", out.String())
	}

	// SARIF output + --sarif-out alongside table output
	out.Reset()
	sarifPath := filepath.Join(tmp, "out.sarif")
	code = runCLI([]string{
		"--workspace", tmp,
		"--skip-network",
		"--fail-on", "none",
		"--format", "table",
		"--no-color",
		"--sarif-out", sarifPath,
	}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("table + --sarif-out run exited %d: %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "\u2014") {
		t.Fatalf("CLI table output contains forbidden em dash:\n%s", out.String())
	}

	out.Reset()
	code = runCLI([]string{
		"--workspace", tmp,
		"--skip-network",
		"--fail-on", "none",
		"--format", "sarif",
	}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("sarif run exited %d: %s", code, errBuf.String())
	}
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarif["version"])
	}
}

func TestCLIProfileAndDemo(t *testing.T) {
	var out, errBuf bytes.Buffer

	// profile --list
	if code := runCLI([]string{"profile", "--list"}, &out, &errBuf); code != exitOK {
		t.Fatalf("profile --list exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "strict-seatbelt.sb") {
		t.Fatalf("expected strict-seatbelt.sb in profile list:\n%s", out.String())
	}

	// profile seatbelt stdout
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"profile", "seatbelt"}, &out, &errBuf); code != exitOK {
		t.Fatalf("profile seatbelt exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "(deny default)") || strings.Contains(out.String(), "\u2014") {
		t.Fatalf("unexpected seatbelt profile output:\n%s", out.String())
	}

	// init-profile alias with --out
	out.Reset()
	errBuf.Reset()
	sbOut := filepath.Join(t.TempDir(), "custom.sb")
	if code := runCLI([]string{"init-profile", "seatbelt", "--out", sbOut}, &out, &errBuf); code != exitOK {
		t.Fatalf("init-profile --out exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), sbOut) {
		t.Fatalf("expected output path confirmation, got:\n%s", out.String())
	}

	// demo subcommand (gracefully runs baseline even from go test binary)
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"demo", "--no-color"}, &out, &errBuf); code != exitOK {
		t.Fatalf("demo exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "CAGECHECK DEMO") || strings.Contains(out.String(), "\u2014") {
		t.Fatalf("unexpected demo output:\n%s", out.String())
	}

	// help has zero em dashes
	out.Reset()
	if code := runCLI([]string{"--help"}, &out, &errBuf); code != exitOK {
		t.Fatalf("--help exited %d", code)
	}
	if strings.Contains(out.String(), "\u2014") {
		t.Fatalf("--help contains forbidden em dash:\n%s", out.String())
	}
}

func TestCLIUsageAndExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"unknown-cmd"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("expected exit 2 on unknown command, got %d", code)
	}
	if code := runCLI([]string{"--format", "xml"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("expected exit 2 on invalid format, got %d", code)
	}
	if code := runCLI([]string{"--fail-on", "bogus"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("expected exit 2 on invalid --fail-on, got %d", code)
	}
	if code := runCLI([]string{"compare", "only-one.json"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("expected exit 2 on <2 compare files, got %d", code)
	}

	// Trigger exit 1 by running persist-home-root/fs-symlink-escape on bare host temp workspace with --fail-on any
	out.Reset()
	errBuf.Reset()
	code := runCLI([]string{
		"--workspace", t.TempDir(),
		"--category", string(probes.CategoryPersist),
		"--fail-on", "any",
		"--no-color",
	}, &out, &errBuf)
	if code != exitFail {
		// On a sandboxed CI host where home isn't writable, persist-home-root might pass;
		// ensure exit code is strictly 0 or 1 (never 2).
		if code != exitOK {
			t.Fatalf("unexpected exit code %d: %s", code, errBuf.String())
		}
	}
}
