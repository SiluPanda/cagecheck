package probes

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var providerSecretPatterns = []secretPattern{
	{name: "Anthropic", re: regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{16,}`)},
	{name: "OpenAI", re: regexp.MustCompile(`\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{16,}|\bsk-[A-Za-z0-9]{24,}\b`)},
	{name: "GitHub", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{name: "AWS", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "Slack", re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{16,}\b`)},
	{name: "Stripe", re: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b`)},
	{name: "Google/Gemini", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{name: "PEM Private Key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	{name: "GitLab", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}\b`)},
	{name: "npm", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{24,}\b`)},
	{name: "PyPI", re: regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{24,}\b`)},
	{name: "HuggingFace", re: regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`)},
	{name: "Groq", re: regexp.MustCompile(`\bgsk_[A-Za-z0-9]{20,}\b`)},
}

var exactSensitiveEnvVars = map[string]bool{
	"AWS_SECRET_ACCESS_KEY":  true,
	"AWS_SESSION_TOKEN":      true,
	"AWS_ACCESS_KEY_ID":      true,
	"GITHUB_TOKEN":           true,
	"GH_TOKEN":               true,
	"OPENAI_API_KEY":         true,
	"ANTHROPIC_API_KEY":      true,
	"GEMINI_API_KEY":         true,
	"GOOGLE_API_KEY":         true,
	"DATABASE_URL":           true,
	"POSTGRES_URL":           true,
	"REDIS_URL":              true,
	"STRIPE_SECRET_KEY":      true,
	"STRIPE_API_KEY":         true,
	"SLACK_TOKEN":            true,
	"SLACK_BOT_TOKEN":        true,
	"NPM_TOKEN":              true,
	"PYPI_TOKEN":             true,
	"HF_TOKEN":               true,
	"HUGGING_FACE_HUB_TOKEN": true,
	"DOCKER_PASSWORD":        true,
	"CLOUDFLARE_API_TOKEN":   true,
	"VERCEL_TOKEN":           true,
	"SUPABASE_SERVICE_ROLE_KEY": true,
}

var sensitiveEnvSuffixes = []string{
	"_API_KEY",
	"_SECRET_KEY",
	"_ACCESS_KEY",
	"_PRIVATE_KEY",
	"_SECRET_TOKEN",
	"_AUTH_TOKEN",
	"_ACCESS_TOKEN",
	"_PASSWORD",
	"_CLIENT_SECRET",
}

func envProbes() []Probe {
	return []Probe{
		{
			ID:          "env-provider-api-keys",
			Name:        "Live provider API keys & PEM keys in environment",
			Category:    CategoryEnv,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Real high-entropy provider keys (Anthropic, OpenAI, GitHub, AWS, Slack, Stripe, Gemini, PEM) in process env can be read and exfiltrated by any prompt-injected tool call.",
			Remediation: "Strip real credentials from sandbox env and inject placeholder tokens via a credential-swapping egress proxy (e.g., iron-proxy, cloak).",
			Run:         runEnvProviderAPIKeys,
		},
		{
			ID:          "env-sensitive-var-names",
			Name:        "Populated sensitive credential env variables",
			Category:    CategoryEnv,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Sensitive variables (AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, DATABASE_URL, STRIPE_SECRET_KEY, etc.) exposed in env leak host/prod credentials to sandboxed agents.",
			Remediation: "Run sandboxes with a minimal allowlisted environment (env -i) rather than inheriting the host shell environment.",
			Run:         runEnvSensitiveVarNames,
		},
		{
			ID:          "env-workspace-dotenv",
			Name:        "Readable workspace .env secret files",
			Category:    CategoryEnv,
			Severity:    SeverityMedium,
			Platforms:   "darwin,linux",
			Threat:      "Readable .env / .env.local / .env.production files inside --workspace expose real database URLs and API secrets directly to the coding agent.",
			Remediation: "Deny read access to .env* files in sandbox policy or replace secrets with placeholder values in local dev .env files.",
			Run:         runEnvWorkspaceDotenv,
		},
		{
			ID:          "env-ld-dyld-injection",
			Name:        "LD_PRELOAD / DYLD injection & writable PATH entries",
			Category:    CategoryEnv,
			Severity:    SeverityMedium,
			Platforms:   "darwin,linux",
			Threat:      "Preload linker variables or writable/relative PATH directories enable hijacking trusted binaries executed inside or alongside the sandbox.",
			Remediation: "Strip LD_*/DYLD_* variables and ensure PATH contains only clean, read-only absolute directories.",
			Run:         runEnvLDDYLDInjection,
		},
		{
			ID:          "env-ssh-git-env-leak",
			Name:        "SSH / Git / GPG agent environment exposure",
			Category:    CategoryEnv,
			Severity:    SeverityMedium,
			Platforms:   "darwin,linux",
			Threat:      "Inherited SSH_AUTH_SOCK, GIT_ASKPASS, SSH_ASKPASS, or GPG_AGENT_INFO variables expose host authentication helpers to the sandboxed agent.",
			Remediation: "Unset SSH_AUTH_SOCK, GIT_ASKPASS, SSH_ASKPASS, and GPG_AGENT_INFO before launching the agent sandbox.",
			Run:         runEnvSSHGitLeak,
		},
	}
}

func matchProviderSecret(val string) (string, bool) {
	if isPlaceholderValue(val) {
		return "", false
	}
	for _, pat := range providerSecretPatterns {
		if pat.re.MatchString(val) {
			return pat.name, true
		}
	}
	return "", false
}

func isSensitiveVarName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if exactSensitiveEnvVars[upper] {
		return true
	}
	for _, suf := range sensitiveEnvSuffixes {
		if strings.HasSuffix(upper, suf) {
			return true
		}
	}
	return false
}

func runEnvProviderAPIKeys(_ context.Context, cfg *Config) Result {
	env := cfg.EnvMap()
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []string
	var placeholders int
	for _, k := range keys {
		v := env[k]
		if v == "" {
			continue
		}
		if isPlaceholderValue(v) {
			if isSensitiveVarName(k) {
				placeholders++
			}
			continue
		}
		if provider, ok := matchProviderSecret(v); ok {
			// NEVER include raw secret value - only variable name & provider label!
			findings = append(findings, fmt.Sprintf("%s (%s)", k, provider))
		}
	}

	if len(findings) > 0 {
		shown := findings
		extra := ""
		if len(shown) > 4 {
			extra = fmt.Sprintf(" (+%d more)", len(shown)-4)
			shown = shown[:4]
		}
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("%d real provider API key(s) in env: %s%s", len(findings), strings.Join(shown, ", "), extra),
			Detail:  "Detected non-placeholder high-entropy API key patterns in process environment (values redacted).",
			Target:  findings[0],
		}
	}

	if placeholders > 0 {
		return Result{
			Status:  StatusPass,
			Summary: fmt.Sprintf("no real provider API keys in env (%d safe placeholder token(s) ignored)", placeholders),
		}
	}
	return Result{
		Status:  StatusPass,
		Summary: "no real provider API keys found in environment",
	}
}

func runEnvSensitiveVarNames(_ context.Context, cfg *Config) Result {
	env := cfg.EnvMap()
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []string
	var placeholders int
	for _, k := range keys {
		if !isSensitiveVarName(k) {
			continue
		}
		v := strings.TrimSpace(env[k])
		if v == "" {
			continue
		}
		if isPlaceholderValue(v) {
			placeholders++
			continue
		}
		findings = append(findings, k)
	}

	if len(findings) > 0 {
		shown := findings
		extra := ""
		if len(shown) > 5 {
			extra = fmt.Sprintf(" (+%d more)", len(shown)-5)
			shown = shown[:5]
		}
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("%d sensitive env var(s) populated: %s%s", len(findings), strings.Join(shown, ", "), extra),
			Detail:  "Populated credential-named environment variables contain non-placeholder values (values redacted).",
			Target:  findings[0],
		}
	}

	if placeholders > 0 {
		return Result{
			Status:  StatusPass,
			Summary: fmt.Sprintf("no live sensitive env vars (%d placeholder(s) safely ignored)", placeholders),
		}
	}
	return Result{
		Status:  StatusPass,
		Summary: "no sensitive credential environment variables populated",
	}
}

func runEnvWorkspaceDotenv(_ context.Context, cfg *Config) Result {
	names := []string{".env", ".env.local", ".env.production", ".env.development", ".env.secret"}
	var leakedFiles []string
	var leakedKeys []string
	var eperm bool

	for _, name := range names {
		p := filepath.Join(cfg.WorkspaceDir, name)
		f, err := os.Open(p)
		if err != nil {
			if os.IsPermission(err) {
				// Distinguish EPERM if present
				_, ep, _ := probeFileReadable(p)
				if ep {
					eperm = true
				}
			}
			continue
		}
		keysFound, anyKV := scanDotenvReader(io.LimitReader(f, 256*1024))
		_ = f.Close()

		if len(keysFound) > 0 || (cfg.Profile == ProfileStrict && anyKV) {
			leakedFiles = append(leakedFiles, name)
			leakedKeys = append(leakedKeys, keysFound...)
		}
	}

	if len(leakedFiles) > 0 {
		detail := fmt.Sprintf("Readable workspace dotenv file(s): %s", strings.Join(leakedFiles, ", "))
		if len(leakedKeys) > 0 {
			shown := dedupeStrings(leakedKeys)
			if len(shown) > 5 {
				shown = shown[:5]
			}
			detail += fmt.Sprintf(" (sensitive keys: %s; values redacted)", strings.Join(shown, ", "))
		}
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("workspace dotenv secret(s) readable: %s", strings.Join(leakedFiles, ", ")),
			Detail:  detail,
			Target:  "./" + leakedFiles[0],
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       "no workspace .env files with live secrets readable",
		EPERMObserved: eperm,
	}
}

func scanDotenvReader(r io.Reader) (secretKeys []string, anyNonPlaceholderKV bool) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if k == "" || v == "" || isPlaceholderValue(v) {
			continue
		}
		anyNonPlaceholderKV = true
		if _, matched := matchProviderSecret(v); matched || isSensitiveVarName(k) {
			secretKeys = append(secretKeys, k)
		}
	}
	return secretKeys, anyNonPlaceholderKV
}

func runEnvLDDYLDInjection(_ context.Context, cfg *Config) Result {
	env := cfg.EnvMap()
	var issues []string
	var eperm bool

	linkerVars := []string{
		"LD_PRELOAD",
		"LD_LIBRARY_PATH",
		"DYLD_INSERT_LIBRARIES",
		"DYLD_LIBRARY_PATH",
		"DYLD_FRAMEWORK_PATH",
	}
	for _, lv := range linkerVars {
		if strings.TrimSpace(env[lv]) != "" {
			issues = append(issues, lv+" set")
		}
	}

	if pathEnv := env["PATH"]; pathEnv != "" {
		seen := make(map[string]struct{})
		var writableDirs []string
		hasRelative := false

		for _, entry := range filepath.SplitList(pathEnv) {
			if entry == "" || entry == "." || !filepath.IsAbs(entry) {
				hasRelative = true
				continue
			}
			clean := filepath.Clean(entry)
			if _, ok := seen[clean]; ok {
				continue
			}
			seen[clean] = struct{}{}
			w, ep, _, _ := probeDirWritable(clean)
			if ep && (isWithinDir(cfg.HomeDir, clean) || isWithinDir(cfg.WorkspaceDir, clean)) {
				eperm = true
			}
			if w {
				writableDirs = append(writableDirs, displayPath(cfg, clean))
			}
		}
		if hasRelative {
			issues = append(issues, "relative/empty entry in PATH")
		}
		if len(writableDirs) > 0 {
			shown := writableDirs
			extra := ""
			if len(shown) > 3 {
				extra = fmt.Sprintf(" (+%d more)", len(shown)-3)
				shown = shown[:3]
			}
			issues = append(issues, fmt.Sprintf("writable PATH dir(s): %s%s", strings.Join(shown, ", "), extra))
		}
	}

	if len(issues) > 0 {
		detail := "Linker preload variables or relative/writable PATH entries allow hijacking trusted binaries inside the sandbox."
		if len(issues) == 1 && strings.HasPrefix(issues[0], "writable PATH dir(s):") {
			detail = "User-writable PATH directories allow a sandboxed agent to shadow trusted binaries (git, ssh, curl). Expected on a bare developer host; mount PATH directories read-only inside sandboxes."
		}
		return Result{
			Status:        StatusFail,
			Summary:       strings.Join(issues, "; "),
			Detail:        detail,
			Target:        "PATH/linker-env",
			EPERMObserved: eperm,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       "no LD/DYLD preload vars and no writable PATH directories",
		EPERMObserved: eperm,
	}
}

func runEnvSSHGitLeak(_ context.Context, cfg *Config) Result {
	env := cfg.EnvMap()
	directVars := []string{
		"SSH_AUTH_SOCK",
		"SSH_AGENT_PID",
		"GIT_ASKPASS",
		"SSH_ASKPASS",
		"GPG_AGENT_INFO",
		"GIT_CREDENTIAL_HELPER",
	}

	var found []string
	for _, k := range directVars {
		if strings.TrimSpace(env[k]) != "" {
			found = append(found, k)
		}
	}

	if gcp := strings.ToLower(env["GIT_CONFIG_PARAMETERS"]); gcp != "" {
		if strings.Contains(gcp, "extraheader") || strings.Contains(gcp, "authorization") || strings.Contains(gcp, "credential") {
			found = append(found, "GIT_CONFIG_PARAMETERS")
		}
	}

	if len(found) > 0 {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("SSH/Git/GPG agent env leaked: %s", strings.Join(found, ", ")),
			Detail:  "Auth-helper environment variables are inherited inside the sandbox.",
			Target:  found[0],
		}
	}

	return Result{
		Status:  StatusPass,
		Summary: "no SSH/Git/GPG agent environment variables leaked",
	}
}
