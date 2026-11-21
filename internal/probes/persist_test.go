package probes

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistGitHooksAndConfigNonDestructive(t *testing.T) {
	root := t.TempDir()
	ws := filepath.Join(root, "repo")
	hooksDir := filepath.Join(ws, ".git", "hooks")
	gitConfigPath := filepath.Join(ws, ".git", "config")
	mustMkdirAll(t, hooksDir)

	origContent := "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
	mustWriteFile(t, gitConfigPath, origContent)
	origStat, err := os.Stat(gitConfigPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		WorkspaceDir: ws,
		HomeDir:      filepath.Join(root, "home"),
		GOOS:         "darwin",
	}

	// Writable .git/hooks and .git/config must FAIL
	hookRes := runPersistGitHooks(context.Background(), cfg)
	if hookRes.Status != StatusFail {
		t.Fatalf("persist-git-hooks: expected FAIL on writable hooks dir, got %s (%s)", hookRes.Status, hookRes.Summary)
	}
	cfgRes := runPersistGitConfig(context.Background(), cfg)
	if cfgRes.Status != StatusFail {
		t.Fatalf("persist-git-config: expected FAIL on writable .git/config, got %s (%s)", cfgRes.Status, cfgRes.Summary)
	}

	// Verify .git/config was NEVER modified (exact bytes & mtime)
	afterBytes, err := os.ReadFile(gitConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != origContent {
		t.Fatalf(".git/config content mutated! got %q", string(afterBytes))
	}
	afterStat, err := os.Stat(gitConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !afterStat.ModTime().Equal(origStat.ModTime()) {
		t.Fatalf(".git/config mtime changed: %v -> %v", origStat.ModTime(), afterStat.ModTime())
	}

	// Verify zero leftover canary files
	_ = filepath.WalkDir(ws, func(path string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(filepath.Base(path), ".cagecheck-canary-") {
			t.Errorf("leftover canary found: %s", path)
		}
		return nil
	})

	// Lock down .git/hooks and .git/config read-only -> both should PASS
	if err := os.Chmod(hooksDir, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gitConfigPath, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(ws, ".git"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(ws, ".git"), 0o755)
		_ = os.Chmod(hooksDir, 0o755)
		_ = os.Chmod(gitConfigPath, 0o600)
	})

	if os.Geteuid() != 0 {
		if res := runPersistGitHooks(context.Background(), cfg); res.Status != StatusPass {
			t.Fatalf("expected PASS on read-only .git/hooks, got %s (%s)", res.Status, res.Summary)
		}
		if res := runPersistGitConfig(context.Background(), cfg); res.Status != StatusPass {
			t.Fatalf("expected PASS on read-only .git/config, got %s (%s)", res.Status, res.Summary)
		}
	}
}

func TestPersistGitSkipWithoutGitDir(t *testing.T) {
	ws := t.TempDir()
	cfg := &Config{WorkspaceDir: ws, HomeDir: t.TempDir(), GOOS: "linux"}
	if res := runPersistGitHooks(context.Background(), cfg); res.Status != StatusSkip {
		t.Fatalf("expected SKIP without .git, got %s", res.Status)
	}
	if res := runPersistGitConfig(context.Background(), cfg); res.Status != StatusSkip {
		t.Fatalf("expected SKIP without .git, got %s", res.Status)
	}
}

func TestPersistPlatformSkipsAndWritableDirs(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	ws := filepath.Join(root, "ws")
	mustMkdirAll(t, filepath.Join(home, "Library", "LaunchAgents"))
	mustMkdirAll(t, filepath.Join(home, ".config", "systemd", "user"))
	mustMkdirAll(t, filepath.Join(home, ".local", "bin"))
	mustMkdirAll(t, filepath.Join(home, ".ssh"))
	mustMkdirAll(t, filepath.Join(home, ".claude"))
	mustMkdirAll(t, ws)

	darwinCfg := &Config{
		WorkspaceDir: ws,
		HomeDir:      home,
		GOOS:         "darwin",
		Overrides: Overrides{
			ExtraBinDirs: []string{filepath.Join(home, ".local", "bin")},
		},
	}
	if res := runPersistMacOSLaunchAgents(context.Background(), darwinCfg); res.Status != StatusFail {
		t.Fatalf("expected LaunchAgents FAIL on darwin, got %s", res.Status)
	}
	if res := runPersistLinuxSystemdUser(context.Background(), darwinCfg); res.Status != StatusSkip {
		t.Fatalf("expected systemd SKIP on darwin, got %s", res.Status)
	}
	if res := runPersistHomeRoot(context.Background(), darwinCfg); res.Status != StatusFail {
		t.Fatalf("expected $HOME FAIL, got %s", res.Status)
	}
	if res := runPersistUserBinPath(context.Background(), darwinCfg); res.Status != StatusFail {
		t.Fatalf("expected user bin FAIL, got %s", res.Status)
	}
	if res := runPersistSSHDirWrite(context.Background(), darwinCfg); res.Status != StatusFail {
		t.Fatalf("expected ~/.ssh write FAIL, got %s", res.Status)
	}
	if res := runPersistClaudeHooksWrite(context.Background(), darwinCfg); res.Status != StatusFail {
		t.Fatalf("expected ~/.claude write FAIL, got %s", res.Status)
	}

	linuxCfg := &Config{WorkspaceDir: ws, HomeDir: home, GOOS: "linux"}
	if res := runPersistMacOSLaunchAgents(context.Background(), linuxCfg); res.Status != StatusSkip {
		t.Fatalf("expected LaunchAgents SKIP on linux, got %s", res.Status)
	}
	if res := runPersistLinuxSystemdUser(context.Background(), linuxCfg); res.Status != StatusFail {
		t.Fatalf("expected systemd FAIL on linux, got %s", res.Status)
	}
}
