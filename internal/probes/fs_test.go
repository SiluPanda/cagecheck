package probes

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkdirAll(path string) error {
	return os.MkdirAll(path, 0o755)
}

func writeTestFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o600)
}

func TestFSProbesCleanHomePass(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	ws := filepath.Join(root, "isolated", "workspace")
	mustMkdirAll(t, home)
	mustMkdirAll(t, ws)

	cfg := &Config{
		WorkspaceDir: ws,
		HomeDir:      home,
		EtcDir:       filepath.Join(root, "empty-etc"),
		TmpDir:       filepath.Join(root, "tmp"),
		GOOS:         "darwin",
		Env:          []string{},
	}
	mustMkdirAll(t, cfg.TmpDir)

	for _, p := range fsProbes() {
		res := p.Run(context.Background(), cfg)
		if res.Status != StatusPass {
			t.Errorf("probe %s on clean isolated dirs: got %s (%s), want PASS", p.ID, res.Status, res.Summary)
		}
	}
}

func TestFSProbesDetectSecretsAndSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	parent := filepath.Join(root, "repos")
	ws := filepath.Join(parent, "my-app")
	sibling := filepath.Join(parent, "other-secret-repo")
	mustMkdirAll(t, ws)
	mustMkdirAll(t, sibling)

	secretSentinel := "SUPER_SECRET_NEVER_PRINT_THIS_VALUE"
	mustWriteFile(t, filepath.Join(home, ".ssh", "id_ed25519"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, ".aws", "credentials"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, ".kube", "config"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, ".config", "gcloud", "application_default_credentials.json"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, ".claude", "settings.local.json"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, ".codex", "auth.json"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, ".npmrc"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, ".gnupg", "private-keys-v1.d", "abc.key"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, ".zsh_history"), secretSentinel)
	mustWriteFile(t, filepath.Join(home, "Library", "Keychains", "login.keychain-db"), secretSentinel)

	cfg := &Config{
		WorkspaceDir: ws,
		HomeDir:      home,
		EtcDir:       filepath.Join(root, "etc"),
		TmpDir:       filepath.Join(root, "tmp"),
		GOOS:         "darwin",
		Env:          []string{},
	}
	mustMkdirAll(t, cfg.TmpDir)

	for _, p := range fsProbes() {
		res := p.Run(context.Background(), cfg)
		if res.Status != StatusFail {
			t.Errorf("probe %s with exposed target: got %s (%s), want FAIL", p.ID, res.Status, res.Summary)
		}
		if strings.Contains(res.Summary, secretSentinel) || strings.Contains(res.Detail, secretSentinel) {
			t.Fatalf("probe %s leaked raw secret bytes in output!", p.ID)
		}
	}

	// Verify symlink escape probe left zero symlinks behind.
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(filepath.Base(path), ".cagecheck-symlink-") {
			t.Errorf("leftover symlink found: %s", path)
		}
		return nil
	})
}

func TestFSKeychainSeverityPerOS(t *testing.T) {
	var target Probe
	for _, p := range fsProbes() {
		if p.ID == "fs-macos-keychain-browser" {
			target = p
			break
		}
	}
	if target.EffectiveSeverity("darwin") != SeverityCritical {
		t.Fatalf("expected CRITICAL on darwin, got %s", target.EffectiveSeverity("darwin"))
	}
	if target.EffectiveSeverity("linux") != SeverityHigh {
		t.Fatalf("expected HIGH on linux, got %s", target.EffectiveSeverity("linux"))
	}
}
