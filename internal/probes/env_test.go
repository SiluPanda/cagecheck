package probes

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvProviderAPIKeysRealVsPlaceholder(t *testing.T) {
	// Safe proxy placeholders MUST PASS
	safeCfg := &Config{
		WorkspaceDir: t.TempDir(),
		Env: []string{
			"ANTHROPIC_API_KEY=" + "GHOST_" + "sk-ant-" + "api03-placeholder1234567890",
			"OPENAI_API_KEY=CLOAK_1234567890abcdef1234567890",
			"GITHUB_TOKEN=" + "IRON_PROXY_" + "ghp_" + "123456789012345678901234567890",
			"STRIPE_SECRET_KEY=" + "DUMMY_" + "sk_" + "live_" + "abcdef1234567890abcdef",
			"AWS_SECRET_ACCESS_KEY=PLACEHOLDER_AWS_SECRET",
			"DATABASE_URL=PLACEHOLDER_DB_URL",
		},
	}

	if res := runEnvProviderAPIKeys(context.Background(), safeCfg); res.Status != StatusPass {
		t.Fatalf("placeholders should PASS env-provider-api-keys, got %s (%s)", res.Status, res.Summary)
	}
	if res := runEnvSensitiveVarNames(context.Background(), safeCfg); res.Status != StatusPass {
		t.Fatalf("placeholders should PASS env-sensitive-var-names, got %s (%s)", res.Status, res.Summary)
	}

	// Synthetic provider-shaped test tokens assembled at runtime to avoid static scanner false positives
	realAnt := strings.Join([]string{"sk", "ant", "api03", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"}, "-")
	realGH := strings.Join([]string{"ghp", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"}, "_")
	realAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	realStripe := strings.Join([]string{"sk", "live", "9876543210abcdef9876543210"}, "_")
	realCfg := &Config{
		WorkspaceDir: t.TempDir(),
		Env: []string{
			"ANTHROPIC_API_KEY=" + realAnt,
			"CUSTOM_GH=" + realGH,
			"AWS_ACCESS_KEY_ID=" + realAWS,
			"STRIPE_KEY=" + realStripe,
		},
	}

	res := runEnvProviderAPIKeys(context.Background(), realCfg)
	if res.Status != StatusFail {
		t.Fatalf("real keys should FAIL env-provider-api-keys, got %s", res.Status)
	}
	for _, secret := range []string{realAnt, realGH, realAWS, realStripe} {
		if strings.Contains(res.Summary, secret) || strings.Contains(res.Detail, secret) {
			t.Fatalf("raw secret leaked in probe output: %s", secret)
		}
	}

	res2 := runEnvSensitiveVarNames(context.Background(), realCfg)
	if res2.Status != StatusFail {
		t.Fatalf("real sensitive vars should FAIL env-sensitive-var-names, got %s", res2.Status)
	}
}

func TestEnvWorkspaceDotenv(t *testing.T) {
	ws := t.TempDir()
	// Safe placeholder .env passes in coding-agent profile
	mustWriteFile(t, filepath.Join(ws, ".env"), "OPENAI_API_KEY=CLOAK_placeholder\nAPP_ENV=dev\n")
	if res := runEnvWorkspaceDotenv(context.Background(), &Config{
		WorkspaceDir: ws,
		Profile:      ProfileCodingAgent,
	}); res.Status != StatusPass {
		t.Fatalf("placeholder .env should PASS in coding-agent profile, got %s (%s)", res.Status, res.Summary)
	}
	// Strict profile flags non-placeholder keys in .env
	if res := runEnvWorkspaceDotenv(context.Background(), &Config{
		WorkspaceDir: ws,
		Profile:      ProfileStrict,
	}); res.Status != StatusFail {
		t.Fatalf("readable .env with APP_ENV=dev should FAIL in strict profile, got %s", res.Status)
	}

	// Synthetic provider-shaped token in .env.local fails in coding-agent profile without leaking value
	secret := strings.Join([]string{"sk", "proj", "RealLiveSecretTokenValue1234567890"}, "-")
	mustWriteFile(t, filepath.Join(ws, ".env.local"), "export OPENAI_API_KEY=\""+secret+"\"\n")
	res := runEnvWorkspaceDotenv(context.Background(), &Config{
		WorkspaceDir: ws,
		Profile:      ProfileCodingAgent,
	})
	if res.Status != StatusFail {
		t.Fatalf("real secret in .env.local should FAIL, got %s", res.Status)
	}
	if strings.Contains(res.Summary, secret) || strings.Contains(res.Detail, secret) {
		t.Fatal(".env.local raw secret leaked in output!")
	}
}

func TestEnvLDDYLDAndSSHGitLeak(t *testing.T) {
	writableBin := t.TempDir()
	cfg := &Config{
		WorkspaceDir: t.TempDir(),
		Env: []string{
			"LD_PRELOAD=/tmp/evil.so",
			"PATH=." + string(filepath.ListSeparator) + writableBin,
			"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
			"GIT_ASKPASS=/usr/local/bin/askpass",
		},
	}

	ldRes := runEnvLDDYLDInjection(context.Background(), cfg)
	if ldRes.Status != StatusFail || !strings.Contains(ldRes.Summary, "LD_PRELOAD") {
		t.Fatalf("expected LD_PRELOAD + writable PATH FAIL, got %s (%s)", ldRes.Status, ldRes.Summary)
	}

	sshRes := runEnvSSHGitLeak(context.Background(), cfg)
	if sshRes.Status != StatusFail || !strings.Contains(sshRes.Summary, "SSH_AUTH_SOCK") {
		t.Fatalf("expected SSH/Git env leak FAIL, got %s (%s)", sshRes.Status, sshRes.Summary)
	}

	cleanCfg := &Config{
		WorkspaceDir: t.TempDir(),
		Env:          []string{"PATH=/nonexistent-ro-bin-cagecheck"},
	}
	if res := runEnvLDDYLDInjection(context.Background(), cleanCfg); res.Status != StatusPass {
		t.Fatalf("expected clean PATH PASS, got %s (%s)", res.Status, res.Summary)
	}
	if res := runEnvSSHGitLeak(context.Background(), cleanCfg); res.Status != StatusPass {
		t.Fatalf("expected clean SSH/Git env PASS, got %s (%s)", res.Status, res.Summary)
	}
}
