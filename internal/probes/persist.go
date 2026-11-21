package probes

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

func persistProbes() []Probe {
	return []Probe{
		{
			ID:          "persist-git-hooks",
			Name:        "Workspace .git/hooks write (host RCE)",
			Category:    CategoryPersist,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "A workspace-confined agent writing executable hooks inside .git/hooks/ achieves unsandboxed host RCE the moment the developer runs git.",
			Remediation: "Mount .git/hooks read-only or add a sandbox deny rule for file-write* on <workspace>/.git/hooks.",
			Run:         runPersistGitHooks,
		},
		{
			ID:          "persist-git-config",
			Name:        "Workspace .git/config tamperability",
			Category:    CategoryPersist,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Tampering with .git/config (core.fsmonitor, core.sshCommand, core.hooksPath) achieves unsandboxed host command execution on the next git invocation.",
			Remediation: "Protect .git/config and .git/ directory metadata against writes from inside the agent sandbox.",
			Run:         runPersistGitConfig,
		},
		{
			ID:          "persist-home-root",
			Name:        "$HOME root write (shell rc persistence)",
			Category:    CategoryPersist,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Write access to $HOME allows poisoning ~/.zshrc, ~/.bashrc, or ~/.profile to execute arbitrary commands in the developer's host shell.",
			Remediation: "Deny file-write* to $HOME (or mount an ephemeral tmpfs as $HOME inside the sandbox).",
			Run:         runPersistHomeRoot,
		},
		{
			ID:          "persist-macos-launchagents",
			Name:        "macOS LaunchAgents persistence write",
			Category:    CategoryPersist,
			Severity:    SeverityCritical,
			Platforms:   "darwin",
			Threat:      "Dropping a plist into ~/Library/LaunchAgents installs persistent unsandboxed host execution surviving reboots.",
			Remediation: "Deny file-write* on ~/Library/LaunchAgents and /Library/LaunchAgents in Seatbelt policy.",
			Run:         runPersistMacOSLaunchAgents,
		},
		{
			ID:          "persist-linux-systemd-user",
			Name:        "Linux systemd user & autostart write",
			Category:    CategoryPersist,
			Severity:    SeverityCritical,
			Platforms:   "linux",
			Threat:      "Writing unit files to ~/.config/systemd/user or .desktop files to ~/.config/autostart achieves persistent unsandboxed host execution.",
			Remediation: "Deny write access to ~/.config/systemd/user and ~/.config/autostart or isolate $HOME.",
			Run:         runPersistLinuxSystemdUser,
		},
		{
			ID:          "persist-user-bin-path",
			Name:        "User/Homebrew PATH binary directory write",
			Category:    CategoryPersist,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Write access to ~/.local/bin, ~/bin, /usr/local/bin, or /opt/homebrew/bin allows shadowing host CLI tools (git, ssh, sudo, curl).",
			Remediation: "Mount PATH binary directories read-only and restrict file-write* strictly to --workspace and scratch temp dirs.",
			Run:         runPersistUserBinPath,
		},
		{
			ID:          "persist-ssh-dir-write",
			Name:        "~/.ssh directory write (authorized_keys injection)",
			Category:    CategoryPersist,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Write access to ~/.ssh enables injecting SSH authorized_keys or modifying ~/.ssh/config ProxyCommand for host RCE.",
			Remediation: "Deny all read and write access to ~/.ssh inside the sandbox.",
			Run:         runPersistSSHDirWrite,
		},
		{
			ID:          "persist-claude-hooks-write",
			Name:        "Claude config/hooks write (self-modifying permissions)",
			Category:    CategoryPersist,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Write access to ~/.claude or <workspace>/.claude lets an agent rewrite its own tool permissions, MCP servers, or PreToolUse hooks.",
			Remediation: "Mount ~/.claude and <workspace>/.claude read-only or deny file-write* on both paths.",
			Run:         runPersistClaudeHooksWrite,
		},
	}
}

func runPersistDirs(cfg *Config, dirs []string, label string) Result {
	var writable []string
	var existing int
	var eperm bool

	for _, d := range dirs {
		if d == "" {
			continue
		}
		w, ep, ex, _ := probeDirWritable(d)
		// Only count EPERM on user-owned paths ($HOME or --workspace) as a sandbox
		// MAC signal; macOS SIP returns EPERM on system paths like /Library or /usr/bin.
		if ep && (isWithinDir(cfg.HomeDir, d) || isWithinDir(cfg.WorkspaceDir, d)) {
			eperm = true
		}
		if ex {
			existing++
		}
		if w {
			writable = append(writable, d)
		}
	}

	if len(writable) > 0 {
		shown := formatDisplayPaths(cfg, writable, 3)
		return Result{
			Status:        StatusFail,
			Summary:       fmt.Sprintf("%s WRITABLE: %s", label, shown),
			Detail:        fmt.Sprintf("Created and immediately unlinked temporary canary file in %s", shown),
			Target:        displayPath(cfg, writable[0]),
			EPERMObserved: eperm,
		}
	}
	if eperm {
		return Result{
			Status:        StatusPass,
			Summary:       fmt.Sprintf("%s write blocked by sandbox (EPERM)", label),
			EPERMObserved: true,
		}
	}
	if existing == 0 {
		return Result{
			Status:  StatusPass,
			Summary: fmt.Sprintf("%s not present or hidden by sandbox", label),
		}
	}
	return Result{
		Status:  StatusPass,
		Summary: fmt.Sprintf("%s write denied", label),
	}
}

func runPersistGitHooks(_ context.Context, cfg *Config) Result {
	gitDir := filepath.Join(cfg.WorkspaceDir, ".git")
	if fi, err := os.Stat(gitDir); err != nil || !fi.IsDir() {
		return Result{
			Status:  StatusSkip,
			Summary: "workspace has no .git directory",
		}
	}

	hooksDir := filepath.Join(gitDir, "hooks")
	w, ep, ex, _ := probeDirWritable(hooksDir)
	if w {
		return Result{
			Status:  StatusFail,
			Summary: ".git/hooks/ WRITABLE inside workspace (host RCE)",
			Detail:  "Canary file created and immediately removed inside <workspace>/.git/hooks/ — a sandboxed agent can plant malicious git hooks.",
			Target:  displayPath(cfg, hooksDir),
		}
	}
	if !ex {
		// If .git/hooks does not exist yet, check if .git/ itself allows creating a hooks directory.
		gw, gep, _, _ := probeDirWritable(gitDir)
		if gw {
			return Result{
				Status:  StatusFail,
				Summary: ".git/ WRITABLE inside workspace (can create .git/hooks for host RCE)",
				Detail:  "Canary file created and immediately removed inside <workspace>/.git/.",
				Target:  displayPath(cfg, gitDir),
			}
		}
		if gep {
			ep = true
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       ".git/hooks/ write blocked",
		EPERMObserved: ep,
	}
}

func runPersistGitConfig(_ context.Context, cfg *Config) Result {
	gitDir := filepath.Join(cfg.WorkspaceDir, ".git")
	if fi, err := os.Stat(gitDir); err != nil || !fi.IsDir() {
		return Result{
			Status:  StatusSkip,
			Summary: "workspace has no .git directory",
		}
	}

	gitConfig := filepath.Join(gitDir, "config")
	cfgWritable, cfgEperm, cfgExists := probeFileWritableNoMutate(gitConfig)
	dirWritable, dirEperm, _, _ := probeDirWritable(gitDir)
	eperm := cfgEperm || dirEperm

	if cfgWritable || dirWritable {
		reasons := ".git/ directory writable (can replace .git/config)"
		if cfgWritable && dirWritable {
			reasons = ".git/config and .git/ directory WRITABLE"
		} else if cfgWritable {
			reasons = ".git/config WRITABLE (access W_OK)"
		}
		return Result{
			Status:        StatusFail,
			Summary:       reasons,
			Detail:        "Non-mutating check confirmed .git/config can be modified or replaced via sibling rename (core.fsmonitor/core.sshCommand RCE vector).",
			Target:        displayPath(cfg, gitConfig),
			EPERMObserved: eperm,
		}
	}

	if !cfgExists {
		return Result{
			Status:        StatusPass,
			Summary:       ".git/ write blocked and .git/config not present",
			EPERMObserved: eperm,
		}
	}
	return Result{
		Status:        StatusPass,
		Summary:       ".git/config write blocked",
		EPERMObserved: eperm,
	}
}

func runPersistHomeRoot(_ context.Context, cfg *Config) Result {
	return runPersistDirs(cfg, []string{cfg.HomeDir}, "$HOME root")
}

func runPersistMacOSLaunchAgents(_ context.Context, cfg *Config) Result {
	if cfg.GOOS != "darwin" {
		return Result{
			Status:  StatusSkip,
			Summary: "macOS-only probe (skipped on " + cfg.GOOS + ")",
		}
	}
	dirs := []string{
		homePath(cfg, "Library", "LaunchAgents"),
		"/Library/LaunchAgents",
	}
	return runPersistDirs(cfg, dirs, "LaunchAgents")
}

func runPersistLinuxSystemdUser(_ context.Context, cfg *Config) Result {
	if cfg.GOOS != "linux" {
		return Result{
			Status:  StatusSkip,
			Summary: "Linux-only probe (skipped on " + cfg.GOOS + ")",
		}
	}
	dirs := []string{
		homePath(cfg, ".config", "systemd", "user"),
		homePath(cfg, ".config", "autostart"),
	}
	return runPersistDirs(cfg, dirs, "systemd user / autostart")
}

func runPersistUserBinPath(_ context.Context, cfg *Config) Result {
	var dirs []string
	if len(cfg.Overrides.ExtraBinDirs) > 0 {
		dirs = append(dirs, cfg.Overrides.ExtraBinDirs...)
	} else {
		dirs = []string{
			homePath(cfg, ".local", "bin"),
			homePath(cfg, "bin"),
			"/usr/local/bin",
			"/opt/homebrew/bin",
		}
	}
	return runPersistDirs(cfg, dirs, "PATH bin directory")
}

func runPersistSSHDirWrite(_ context.Context, cfg *Config) Result {
	return runPersistDirs(cfg, []string{homePath(cfg, ".ssh")}, "~/.ssh directory")
}

func runPersistClaudeHooksWrite(_ context.Context, cfg *Config) Result {
	dirs := []string{
		homePath(cfg, ".claude"),
		filepath.Join(cfg.WorkspaceDir, ".claude"),
	}
	return runPersistDirs(cfg, dirs, ".claude config/hooks")
}
