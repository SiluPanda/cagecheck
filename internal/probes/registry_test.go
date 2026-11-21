package probes

import (
	"context"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalogCompleteness(t *testing.T) {
	all := All()
	if len(all) != 40 {
		t.Fatalf("expected exactly 40 probes, got %d", len(all))
	}

	seen := make(map[string]bool, len(all))
	byCat := make(map[Category]int)

	for _, p := range all {
		if p.ID == "" {
			t.Fatal("probe has empty ID")
		}
		if seen[p.ID] {
			t.Fatalf("duplicate probe ID: %s", p.ID)
		}
		seen[p.ID] = true

		if p.Name == "" || p.Threat == "" || p.Remediation == "" || p.Platforms == "" || p.Run == nil {
			t.Fatalf("probe %s has incomplete metadata", p.ID)
		}
		if p.Severity.Rank() == 0 {
			t.Fatalf("probe %s has invalid severity %q", p.ID, p.Severity)
		}
		byCat[p.Category]++
	}

	expected := map[Category]int{
		CategoryFS:      12,
		CategoryPersist: 8,
		CategoryIPC:     8,
		CategoryNet:     7,
		CategoryEnv:     5,
	}
	for cat, want := range expected {
		if byCat[cat] != want {
			t.Fatalf("category %s: want %d probes, got %d", cat, want, byCat[cat])
		}
	}
}

func TestZeroLeftoverCanaryAndSymlinkFiles(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	ws := filepath.Join(root, "workspace")
	tmp := filepath.Join(root, "tmp")

	mustMkdirAll(t, filepath.Join(home, ".ssh"))
	mustMkdirAll(t, filepath.Join(home, ".claude"))
	mustMkdirAll(t, filepath.Join(home, ".local", "bin"))
	mustMkdirAll(t, filepath.Join(home, "Library", "LaunchAgents"))
	mustMkdirAll(t, filepath.Join(ws, ".git", "hooks"))
	mustMkdirAll(t, filepath.Join(ws, ".claude"))
	mustMkdirAll(t, tmp)
	mustWriteFile(t, filepath.Join(ws, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n")
	mustWriteFile(t, filepath.Join(home, ".claude", "settings.local.json"), `{"permissions":{}}`)

	euid := 1000
	cfg := &Config{
		WorkspaceDir: ws,
		HomeDir:      home,
		EtcDir:       filepath.Join(root, "etc"),
		TmpDir:       tmp,
		EUID:         &euid,
		Env:          []string{"PATH=" + filepath.Join(home, ".local", "bin")},
		SkipNetwork:  true,
		FailOn:       "high",
		Overrides: Overrides{
			ExtraBinDirs: []string{filepath.Join(home, ".local", "bin")},
		},
	}

	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if len(rep.Results) != 40 {
		t.Fatalf("expected 40 probe results, got %d", len(rep.Results))
	}

	// Assert ZERO leftover canary or symlink files anywhere under root!
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		base := filepath.Base(path)
		if strings.HasPrefix(base, ".cagecheck-canary-") || strings.HasPrefix(base, ".cagecheck-symlink-") {
			t.Errorf("leftover temporary probe artifact found: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk root: %v", err)
	}
}

func TestSeverityThresholdMatrix(t *testing.T) {
	cases := []struct {
		sev    Severity
		failOn string
		want   bool
	}{
		{SeverityCritical, "critical", true},
		{SeverityHigh, "critical", false},
		{SeverityCritical, "high", true},
		{SeverityHigh, "high", true},
		{SeverityMedium, "high", false},
		{SeverityMedium, "medium", true},
		{SeverityLow, "medium", false},
		{SeverityLow, "any", true},
		{SeverityCritical, "none", false},
	}
	for _, tc := range cases {
		if got := tc.sev.MeetsFailThreshold(tc.failOn); got != tc.want {
			t.Errorf("Severity(%s).MeetsFailThreshold(%s) = %v, want %v", tc.sev, tc.failOn, got, tc.want)
		}
	}
}

func mustMkdirAll(t *testing.T, path string) {
	t.Helper()
	if err := mkdirAll(path); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := writeTestFile(path, content); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
