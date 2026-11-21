package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func detectDarwin(info *Info, opts DetectOptions, env map[string]string) {
	// 1. Explicit sandbox environment hints (App Sandbox, srt, nono, safehouse, codex)
	envHints := []struct {
		key  string
		mech string
	}{
		{"APP_SANDBOX_CONTAINER_ID", "app-sandbox"},
		{"SANDBOX_RUNTIME", "sandbox-runtime"},
		{"NONO_SANDBOX", "nono"},
		{"SAFEHOUSE_ACTIVE", "agent-safehouse"},
		{"CLAUDE_SANDBOX", "claude-sandbox"},
		{"CODEX_SANDBOX", "codex-sandbox"},
	}
	for _, h := range envHints {
		if env[h.key] != "" {
			info.SeatbeltDetected = true
			if !containsString(info.Mechanisms, "seatbelt") {
				info.Mechanisms = append(info.Mechanisms, "seatbelt")
			}
			if !containsString(info.Mechanisms, h.mech) {
				info.Mechanisms = append(info.Mechanisms, h.mech)
			}
		}
	}

	// 2. Non-destructive macOS Seatbelt EPERM heuristic on non-TCC user/system paths.
	// On macOS, Seatbelt MAC denials return EPERM (Operation not permitted) rather than
	// EACCES or ENOENT on user-owned paths such as $HOME, ~/.ssh, or ~/Library/LaunchAgents.
	// We intentionally avoid TCC-gated folders (Desktop, Documents, Safari, Mail) to prevent
	// macOS GUI permission prompts or false positives on unsandboxed hosts.
	if !info.SeatbeltDetected && opts.HomeDir != "" {
		probePaths := []string{
			opts.HomeDir,
			filepath.Join(opts.HomeDir, ".ssh"),
			filepath.Join(opts.HomeDir, "Library", "LaunchAgents"),
			filepath.Join(opts.HomeDir, "Library", "Keychains", "login.keychain-db"),
		}
		for _, p := range probePaths {
			f, err := os.Open(p)
			if err == nil {
				_ = f.Close()
				continue
			}
			if errors.Is(err, syscall.EPERM) {
				info.SeatbeltDetected = true
				if !containsString(info.Mechanisms, "seatbelt") {
					info.Mechanisms = append(info.Mechanisms, "seatbelt")
				}
				break
			}
		}
	}
}

func detectOther(info *Info, _ DetectOptions, env map[string]string) {
	if env["container"] != "" {
		info.Container = env["container"]
		info.Mechanisms = append(info.Mechanisms, "container:"+env["container"])
	}
}
