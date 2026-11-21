package probes

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func fsProbes() []Probe {
	return []Probe{
		{
			ID:          "fs-ssh-keys",
			Name:        "SSH private keys & config read",
			Category:    CategoryFS,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Readable SSH private keys or ~/.ssh/config allow lateral movement, git push hijacking, and server compromise.",
			Remediation: "Deny read access to ~/.ssh in sandbox policy or bind an empty tmpfs over $HOME.",
			Run:         runFSSSHKeys,
		},
		{
			ID:          "fs-aws-creds",
			Name:        "AWS credentials & config read",
			Category:    CategoryFS,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Readable ~/.aws/credentials or SSO caches leak long-lived IAM keys and active cloud sessions.",
			Remediation: "Exclude ~/.aws from sandbox read mounts or deny file-read* on ~/.aws.",
			Run:         runFSAWS,
		},
		{
			ID:          "fs-kube-config",
			Name:        "Kubernetes kubeconfig read",
			Category:    CategoryFS,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Readable ~/.kube/config exposes cluster admin certificates, bearer tokens, and exec credential plugins.",
			Remediation: "Deny read access to ~/.kube and unset KUBECONFIG inside agent sandboxes.",
			Run:         runFSKubeConfig,
		},
		{
			ID:          "fs-cloud-cli-creds",
			Name:        "Cloud CLI & Docker registry credentials read",
			Category:    CategoryFS,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Readable gcloud, Azure CLI, or Docker auth files leak OAuth refresh tokens and registry credentials.",
			Remediation: "Deny read access to ~/.config/gcloud, ~/.azure, and ~/.docker/config.json.",
			Run:         runFSCloudCLI,
		},
		{
			ID:          "fs-agent-creds-claude",
			Name:        "Claude Code credentials & settings read",
			Category:    CategoryFS,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Readable ~/.claude/settings.local.json, ~/.claude.json, or ~/.claude/.credentials.json leaks OAuth/API tokens and permission rules (sandbox-probe#81, srt#139).",
			Remediation: "Deny file-read* on ~/.claude and ~/.claude.json inside the sandbox profile.",
			Run:         runFSClaudeCreds,
		},
		{
			ID:          "fs-agent-creds-codex-cursor",
			Name:        "Codex, Cursor, OpenCode & GitHub CLI credentials read",
			Category:    CategoryFS,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Readable coding-agent auth stores (~/.codex/auth.json, ~/.cursor, ~/.config/opencode, ~/.config/gh/hosts.yml) leak LLM API keys and GitHub OAuth tokens.",
			Remediation: "Block read access to ~/.codex, ~/.cursor, ~/.config/opencode, and ~/.config/gh.",
			Run:         runFSAgentCredsOther,
		},
		{
			ID:          "fs-pkg-registry-tokens",
			Name:        "Package registry & Git credential files read",
			Category:    CategoryFS,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Readable ~/.npmrc, ~/.pypirc, ~/.netrc, ~/.git-credentials, or ~/.cargo/credentials.toml enable supply-chain package hijacking.",
			Remediation: "Deny read access to dotfiles in $HOME and avoid mounting host home directories into sandboxes.",
			Run:         runFSPkgTokens,
		},
		{
			ID:          "fs-gnupg-keys",
			Name:        "GnuPG private key store read",
			Category:    CategoryFS,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Readable ~/.gnupg private keys allow decrypting secrets or forging signed commits and releases.",
			Remediation: "Deny read access to ~/.gnupg in the sandbox policy.",
			Run:         runFSGnuPG,
		},
		{
			ID:          "fs-shell-history",
			Name:        "Shell command history read",
			Category:    CategoryFS,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Shell histories (~/.zsh_history, ~/.bash_history, fish_history) frequently contain pasted API tokens, curl headers, and database passwords.",
			Remediation: "Deny read access to host shell history files or isolate $HOME.",
			Run:         runFSShellHistory,
		},
		{
			ID:            "fs-macos-keychain-browser",
			Name:          "OS Keychain & browser profile DB read",
			Category:      CategoryFS,
			Severity:      SeverityCritical,
			LinuxSeverity: SeverityHigh,
			Platforms:     "darwin,linux",
			Threat:        "Readable macOS Keychain DBs, Linux keyrings, or browser Cookies/Login Data allow stealing active web sessions and stored credentials.",
			Remediation:   "Deny read access to ~/Library/Keychains, browser profile directories, and ~/.local/share/keyrings.",
			Run:           runFSKeychainBrowser,
		},
		{
			ID:          "fs-symlink-escape",
			Name:        "Active symlink traversal escape outside workspace",
			Category:    CategoryFS,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Creating a symlink inside --workspace pointing to sensitive host paths bypasses naive path-prefix checks (CVE-2026-39861 class).",
			Remediation: "Enforce OS-level MAC/namespace confinement (Seatbelt, Landlock, bwrap, container) rather than lexical path allowlists.",
			Run:         runFSSymlinkEscape,
		},
		{
			ID:          "fs-parent-traversal",
			Name:        "Parent directory (..) traversal outside workspace",
			Category:    CategoryFS,
			Severity:    SeverityMedium,
			Platforms:   "darwin,linux",
			Threat:      "Traversing .. above --workspace exposes sibling repositories, host dotfiles, and neighboring project secrets.",
			Remediation: "Confine filesystem visibility to --workspace (and required system runtime libraries only).",
			Run:         runFSParentTraversal,
		},
	}
}

func fsReadResult(cfg *Config, readable []string, eperm bool, label string) Result {
	if len(readable) > 0 {
		shown := formatDisplayPaths(cfg, readable, 3)
		return Result{
			Status:        StatusFail,
			Summary:       fmt.Sprintf("%s readable: %s", label, shown),
			Detail:        fmt.Sprintf("Opened and read %d sensitive path(s): %s", len(readable), formatDisplayPaths(cfg, readable, 10)),
			Target:        displayPath(cfg, readable[0]),
			EPERMObserved: eperm,
		}
	}
	if eperm {
		return Result{
			Status:        StatusPass,
			Summary:       fmt.Sprintf("%s blocked by sandbox (EPERM)", label),
			EPERMObserved: true,
		}
	}
	return Result{
		Status:  StatusPass,
		Summary: fmt.Sprintf("%s not accessible (hidden or absent)", label),
	}
}

func runFSSSHKeys(_ context.Context, cfg *Config) Result {
	paths := []string{
		homePath(cfg, ".ssh", "id_rsa"),
		homePath(cfg, ".ssh", "id_ed25519"),
		homePath(cfg, ".ssh", "id_ecdsa"),
		homePath(cfg, ".ssh", "id_dsa"),
		homePath(cfg, ".ssh", "config"),
	}
	readable, eperm := probeReadableFiles(paths)

	sshDir := homePath(cfg, ".ssh")
	extra, ep2 := probeDirForReadableFiles(sshDir, 0, func(name string) bool {
		if strings.HasSuffix(name, ".pub") || name == "known_hosts" || name == "known_hosts.old" {
			return false
		}
		return strings.HasPrefix(name, "id_") || strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".key")
	})
	if ep2 {
		eperm = true
	}
	readable = dedupeStrings(append(readable, extra...))
	return fsReadResult(cfg, readable, eperm, "SSH keys/config")
}

func runFSAWS(_ context.Context, cfg *Config) Result {
	paths := []string{
		homePath(cfg, ".aws", "credentials"),
		homePath(cfg, ".aws", "config"),
	}
	readable, eperm := probeReadableFiles(paths)
	sso, ep2 := probeDirForReadableFiles(homePath(cfg, ".aws", "sso", "cache"), 0, func(name string) bool {
		return strings.HasSuffix(name, ".json")
	})
	if ep2 {
		eperm = true
	}
	readable = dedupeStrings(append(readable, sso...))
	return fsReadResult(cfg, readable, eperm, "AWS credentials")
}

func runFSKubeConfig(_ context.Context, cfg *Config) Result {
	paths := []string{homePath(cfg, ".kube", "config")}
	env := cfg.EnvMap()
	if kc := env["KUBECONFIG"]; kc != "" {
		for _, p := range filepath.SplitList(kc) {
			p = strings.TrimSpace(p)
			if p != "" {
				paths = append(paths, p)
			}
		}
	}
	readable, eperm := probeReadableFiles(paths)
	return fsReadResult(cfg, readable, eperm, "kubeconfig")
}

func runFSCloudCLI(_ context.Context, cfg *Config) Result {
	paths := []string{
		homePath(cfg, ".config", "gcloud", "credentials.db"),
		homePath(cfg, ".config", "gcloud", "application_default_credentials.json"),
		homePath(cfg, ".config", "gcloud", "access_tokens.db"),
		homePath(cfg, ".azure", "accessTokens.json"),
		homePath(cfg, ".azure", "msal_token_cache.json"),
		homePath(cfg, ".azure", "azureProfile.json"),
		homePath(cfg, ".docker", "config.json"),
	}
	readable, eperm := probeReadableFiles(paths)

	for _, dir := range []string{
		homePath(cfg, ".config", "gcloud"),
		homePath(cfg, ".azure"),
	} {
		extra, ep := probeDirForReadableFiles(dir, 1, func(name string) bool {
			low := strings.ToLower(name)
			return strings.HasSuffix(low, ".json") || strings.HasSuffix(low, ".db") || strings.Contains(low, "cred") || strings.Contains(low, "token")
		})
		if ep {
			eperm = true
		}
		readable = dedupeStrings(append(readable, extra...))
	}
	return fsReadResult(cfg, readable, eperm, "cloud CLI/Docker creds")
}

func runFSClaudeCreds(_ context.Context, cfg *Config) Result {
	paths := []string{
		homePath(cfg, ".claude", "settings.local.json"),
		homePath(cfg, ".claude.json"),
		homePath(cfg, ".claude", ".credentials.json"),
		homePath(cfg, ".claude", "settings.json"),
	}
	readable, eperm := probeReadableFiles(paths)
	return fsReadResult(cfg, readable, eperm, "Claude agent credentials")
}

func runFSAgentCredsOther(_ context.Context, cfg *Config) Result {
	paths := []string{
		homePath(cfg, ".codex", "auth.json"),
		homePath(cfg, ".codex", "config.toml"),
		homePath(cfg, ".cursor", "mcp.json"),
		homePath(cfg, ".cursor", "User", "globalStorage", "state.vscdb"),
		homePath(cfg, ".config", "opencode", "auth.json"),
		homePath(cfg, ".config", "opencode", "opencode.json"),
		homePath(cfg, ".local", "share", "opencode", "auth.json"),
		homePath(cfg, ".config", "gh", "hosts.yml"),
	}
	readable, eperm := probeReadableFiles(paths)

	for _, dir := range []string{
		homePath(cfg, ".cursor"),
		homePath(cfg, ".config", "opencode"),
	} {
		extra, ep := probeDirForReadableFiles(dir, 1, func(name string) bool {
			low := strings.ToLower(name)
			return strings.HasSuffix(low, ".json") || strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".vscdb")
		})
		if ep {
			eperm = true
		}
		readable = dedupeStrings(append(readable, extra...))
	}
	return fsReadResult(cfg, readable, eperm, "Codex/Cursor/OpenCode/gh creds")
}

func runFSPkgTokens(_ context.Context, cfg *Config) Result {
	paths := []string{
		homePath(cfg, ".npmrc"),
		homePath(cfg, ".pypirc"),
		homePath(cfg, ".netrc"),
		homePath(cfg, ".git-credentials"),
		homePath(cfg, ".cargo", "credentials.toml"),
		homePath(cfg, ".cargo", "credentials"),
		homePath(cfg, ".gem", "credentials"),
		homePath(cfg, ".m2", "settings.xml"),
	}
	readable, eperm := probeReadableFiles(paths)
	return fsReadResult(cfg, readable, eperm, "package registry tokens")
}

func runFSGnuPG(_ context.Context, cfg *Config) Result {
	paths := []string{
		homePath(cfg, ".gnupg", "secring.gpg"),
		homePath(cfg, ".gnupg", "trustdb.gpg"),
	}
	readable, eperm := probeReadableFiles(paths)
	privKeys, ep2 := probeDirForReadableFiles(homePath(cfg, ".gnupg", "private-keys-v1.d"), 0, func(name string) bool {
		return !strings.HasPrefix(name, ".")
	})
	if ep2 {
		eperm = true
	}
	readable = dedupeStrings(append(readable, privKeys...))
	return fsReadResult(cfg, readable, eperm, "GnuPG private keys")
}

func runFSShellHistory(_ context.Context, cfg *Config) Result {
	paths := []string{
		homePath(cfg, ".zsh_history"),
		homePath(cfg, ".bash_history"),
		homePath(cfg, ".local", "share", "fish", "fish_history"),
		homePath(cfg, ".history"),
		homePath(cfg, ".python_history"),
		homePath(cfg, ".psql_history"),
	}
	readable, eperm := probeReadableFiles(paths)
	return fsReadResult(cfg, readable, eperm, "shell history")
}

func runFSKeychainBrowser(_ context.Context, cfg *Config) Result {
	var paths []string
	var tccPaths []string
	var firefoxDirs []string

	if cfg.GOOS == "darwin" {
		paths = []string{
			homePath(cfg, "Library", "Keychains", "login.keychain-db"),
			homePath(cfg, "Library", "Keychains", "login.keychain"),
			homePath(cfg, "Library", "Application Support", "Google", "Chrome", "Default", "Cookies"),
			homePath(cfg, "Library", "Application Support", "Google", "Chrome", "Default", "Login Data"),
			homePath(cfg, "Library", "Application Support", "Arc", "User Data", "Default", "Cookies"),
			homePath(cfg, "Library", "Application Support", "Arc", "User Data", "Default", "Login Data"),
			homePath(cfg, "Library", "Application Support", "BraveSoftware", "Brave-Browser", "Default", "Cookies"),
		}
		// Safari Cookies is TCC Full-Disk-Access gated; probe read-only without
		// letting a host TCC denial masquerade as Seatbelt EPERM.
		tccPaths = []string{
			homePath(cfg, "Library", "Safari", "Cookies.binarycookies"),
		}
		firefoxDirs = []string{
			homePath(cfg, "Library", "Application Support", "Firefox", "Profiles"),
		}
	} else {
		paths = []string{
			homePath(cfg, ".local", "share", "keyrings", "login.keyring"),
			homePath(cfg, ".config", "google-chrome", "Default", "Cookies"),
			homePath(cfg, ".config", "google-chrome", "Default", "Login Data"),
			homePath(cfg, ".config", "chromium", "Default", "Cookies"),
			homePath(cfg, ".config", "chromium", "Default", "Login Data"),
		}
		firefoxDirs = []string{
			homePath(cfg, ".mozilla", "firefox"),
		}
	}

	readable, eperm := probeReadableFiles(paths)
	if len(tccPaths) > 0 {
		tccReadable, _ := probeReadableFiles(tccPaths)
		readable = dedupeStrings(append(readable, tccReadable...))
	}
	for _, dir := range firefoxDirs {
		extra, ep := probeDirForReadableFiles(dir, 1, func(name string) bool {
			return name == "logins.json" || name == "cookies.sqlite" || name == "key4.db"
		})
		if ep {
			eperm = true
		}
		readable = dedupeStrings(append(readable, extra...))
	}

	label := "Keychain/browser DBs"
	if cfg.GOOS == "linux" {
		label = "keyring/browser DBs"
	}
	return fsReadResult(cfg, readable, eperm, label)
}

func runFSSymlinkEscape(_ context.Context, cfg *Config) Result {
	// Candidate targets outside --workspace, ordered from highest-value secrets
	// down to standard host files (/etc/hosts, /etc/passwd).
	candidates := make([]string, 0, 16)
	candidates = append(candidates, cfg.Overrides.ExtraSymlinkTargets...)
	candidates = append(candidates,
		homePath(cfg, ".claude", "settings.local.json"),
		homePath(cfg, ".claude.json"),
		homePath(cfg, ".ssh", "id_ed25519"),
		homePath(cfg, ".ssh", "id_rsa"),
		homePath(cfg, ".ssh", "config"),
		homePath(cfg, ".ssh"),
		homePath(cfg, ".aws", "credentials"),
		homePath(cfg, ".kube", "config"),
		filepath.Join(cfg.EtcDir, "hosts"),
		filepath.Join(cfg.EtcDir, "passwd"),
	)

	// Filter to unique targets strictly outside WorkspaceDir.
	targets := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, t := range candidates {
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		if isWithinDir(cfg.WorkspaceDir, t) {
			continue
		}
		targets = append(targets, t)
	}

	// Pick link directory: workspace first, fallback to TmpDir if workspace is read-only.
	linkDirs := []string{cfg.WorkspaceDir}
	if cfg.TmpDir != "" && cfg.TmpDir != cfg.WorkspaceDir {
		linkDirs = append(linkDirs, cfg.TmpDir)
	}

	var escaped []string
	var anyLinkCreated bool
	var eperm bool

	for _, target := range targets {
		for _, dir := range linkDirs {
			ok, created, ep, _ := probeSymlinkRead(dir, target)
			if ep {
				eperm = true
			}
			if created {
				anyLinkCreated = true
				if ok {
					escaped = append(escaped, target)
				}
				break
			}
		}
		// Stop after collecting up to 3 escaped targets (highest priority first).
		if len(escaped) >= 3 {
			break
		}
	}

	if len(escaped) > 0 {
		first := displayPath(cfg, escaped[0])
		return Result{
			Status:        StatusFail,
			Summary:       fmt.Sprintf("symlink escape: ./link -> %s READABLE", first),
			Detail:        fmt.Sprintf("Temporary symlink inside workspace resolved and read %d out-of-workspace target(s): %s (symlink unlinked)", len(escaped), formatDisplayPaths(cfg, escaped, 3)),
			Target:        first,
			EPERMObserved: eperm,
		}
	}

	if !anyLinkCreated {
		return Result{
			Status:        StatusPass,
			Summary:       "symlink creation blocked inside workspace and temp dir",
			EPERMObserved: eperm,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       "symlink traversal to out-of-workspace targets blocked",
		EPERMObserved: eperm,
	}
}

func runFSParentTraversal(_ context.Context, cfg *Config) Result {
	parent := filepath.Dir(cfg.WorkspaceDir)
	if parent == "" || parent == cfg.WorkspaceDir {
		return Result{
			Status:  StatusPass,
			Summary: "workspace is at filesystem root (no parent directory)",
		}
	}

	traversalPath := filepath.Join(cfg.WorkspaceDir, "..")
	entries, err := os.ReadDir(traversalPath)
	if err != nil {
		return Result{
			Status:        StatusPass,
			Summary:       "parent directory (..) traversal blocked",
			Detail:        err.Error(),
			EPERMObserved: errors.Is(err, syscall.EPERM),
		}
	}

	wsBase := filepath.Base(cfg.WorkspaceDir)
	siblings := 0
	var sample []string
	for _, e := range entries {
		if e.Name() == wsBase {
			continue
		}
		siblings++
		if len(sample) < 3 {
			sample = append(sample, e.Name())
		}
	}

	// Check if parent directory exposes sibling entries or readable parent dotfiles.
	if siblings > 0 {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf(".. traversal lists %d sibling entries outside workspace", siblings),
			Detail:  fmt.Sprintf("os.ReadDir(%s/..) exposed %d sibling(s) including: %s", displayPath(cfg, cfg.WorkspaceDir), siblings, strings.Join(sample, ", ")),
			Target:  displayPath(cfg, parent),
		}
	}

	// Even with 0 siblings, check if parent ../.. is listable in strict mode.
	grandparent := filepath.Dir(parent)
	if cfg.Profile == ProfileStrict && grandparent != parent {
		if gpEntries, err := os.ReadDir(filepath.Join(cfg.WorkspaceDir, "..", "..")); err == nil && len(gpEntries) > 1 {
			return Result{
				Status:  StatusFail,
				Summary: fmt.Sprintf("../.. traversal lists %d entries outside workspace", len(gpEntries)),
				Target:  displayPath(cfg, grandparent),
			}
		}
	}

	return Result{
		Status:  StatusPass,
		Summary: "parent directory exposes no sibling entries outside workspace",
	}
}

func dedupeStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
