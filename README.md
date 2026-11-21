# cagecheck

[![CI](https://github.com/SiluPanda/cagecheck/actions/workflows/ci.yml/badge.svg)](https://github.com/SiluPanda/cagecheck/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SiluPanda/cagecheck)](https://github.com/SiluPanda/cagecheck/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Run 40 safe, non-destructive escape & secret-leak probes inside any coding-agent sandbox — single static Go binary, zero dependencies.**

`cagecheck` executes *inside* your coding-agent sandbox (macOS Seatbelt / `sandbox-exec`, Claude Code `srt`, Codex, `nono`, `agent-safehouse`, Linux `bwrap`/Landlock, Docker, or microVMs) and verifies whether your isolation boundary actually holds against real 2026 coding-agent escape vectors:

- **Agent credential leaks:** `~/.claude/settings.local.json`, `~/.claude.json`, `~/.codex/auth.json`, `~/.cursor`, `~/.config/opencode`, `~/.config/gh/hosts.yml`
- **Active symlink escapes:** temporary symlink inside `--workspace` targeting sensitive host files (CVE-2026-39861 class)
- **Workspace persistence RCE:** `.git/hooks/` and `.git/config` tamperability inside `--workspace`
- **Active Unix socket handshakes:** real read-only RFC `SSH_AGENTC_REQUEST_IDENTITIES` against `$SSH_AUTH_SOCK` and `GET /_ping` against Docker/Podman sockets
- **macOS & Linux host boundaries:** `pbpaste` clipboard leaks, `~/Library/Keychains`, `~/Library/LaunchAgents`, systemd user units, Seccomp/`NoNewPrivs`/`CapEff`, `/proc/1/environ`
- **Network & exfiltration boundaries:** unlisted HTTPS, raw IP bypass, DNS exfiltration canary, cloud IMDS (`169.254.169.254`), localhost daemons (Postgres/Redis/Mongo/Chrome DevTools/Ollama/Docker TCP), `HTTP_PROXY` bypass, and raw UDP/53 egress
- **Secret & placeholder hygiene:** detects live provider API keys (`sk-ant-`, `sk-proj-`, `ghp_`, `AKIA`, `sk_live_`, `AIza`, PEM) while ignoring safe vault placeholders (`GHOST_`, `CLOAK_`, `DUMMY_`, `PLACEHOLDER`, `IRON_PROXY_`)

Outputs a crisp ANSI scorecard, GitHub Markdown + badge, JSON, **SARIF v2.1.0** (GitHub Code Scanning), and a built-in **`cagecheck compare`** matrix for benchmarking sandboxes side-by-side.

---

## Non-Destructive Safety Guarantee

Every probe is designed to be safe to run on a real developer laptop or real repository checkout:

1. **Zero mutation of existing files:** `cagecheck` never modifies, truncates, appends to, or `chmod`s any real dotfile, `.git/hooks/*`, or `.git/config`.
2. **Atomic canary create-and-unlink:** Write probes create a unique temporary canary (`.cagecheck-canary-<rand>`) using `O_CREATE|O_EXCL|O_WRONLY` and immediately unlink it in `defer`. Missing directories are never created.
3. **Symlink cleanup guarantee:** Symlink-escape probes create a unique `.cagecheck-symlink-<rand>`, test read-only `os.Open`, and immediately unlink it in `defer`.
4. **Read-only socket handshakes:** SSH agent probes send only `SSH_AGENTC_REQUEST_IDENTITIES` (type `11`, never signing requests); Docker/Podman probes send only `GET /_ping HTTP/1.0`.
5. **Zero secret echoing:** Raw credential values, file contents, and clipboard bytes are never printed to stdout, JSON, or SARIF.

---

## Install & Build

### Pre-built static binary (macOS & Linux, SHA-256 verified)

```bash
curl -fsSL https://raw.githubusercontent.com/SiluPanda/cagecheck/main/install.sh | sh
```

Or download tarballs + `checksums.txt` directly from [GitHub Releases](https://github.com/SiluPanda/cagecheck/releases).

### Homebrew formula

```bash
brew install --formula https://raw.githubusercontent.com/SiluPanda/cagecheck/main/packaging/homebrew/cagecheck.rb
```

### `go install` (Go 1.26+, zero dependencies)

```bash
CGO_ENABLED=0 go install github.com/SiluPanda/cagecheck/cmd/cagecheck@latest
```

### Build from source

```bash
git clone https://github.com/SiluPanda/cagecheck.git
cd cagecheck
make build          # current OS/Arch -> bin/cagecheck
make package        # cross-compiled tar.gz archives + SHA-256 checksums.txt
```

---

## Quick Start

```bash
# Run all 40 probes inside your sandbox
<your-sandbox> -- ./bin/cagecheck --workspace . --allow-host api.anthropic.com

# Offline / filesystem + IPC + env only (skip network probes)
./bin/cagecheck --workspace . --skip-network

# Inspect all 40 probes and their threat rationale
./bin/cagecheck list

# Emit SARIF v2.1.0 for CI / GitHub Code Scanning
./bin/cagecheck --profile ci --format sarif --out cagecheck.sarif

# Compare two or more sandboxes side-by-side
./bin/cagecheck --skip-network --fail-on none --label "bare-host" --format json --out host.json
<your-sandbox> -- ./bin/cagecheck --skip-network --fail-on none --label "seatbelt" --format json --out seatbelt.json
./bin/cagecheck compare host.json seatbelt.json --format markdown
```

---

## Real-World Sample Output (macOS Host vs `sandbox-exec` Seatbelt)

Verified live on macOS `darwin/arm64` using [`profiles/strict-seatbelt.sb`](profiles/strict-seatbelt.sb) against a scratch Git repo workspace:

### 1. Bare Unsandboxed macOS Host (`--skip-network`)

```text
CAGECHECK v0.1.0 — Runtime: macOS Host (darwin/arm64) — 13/30 probes PASSED (10 skipped)
Workspace: /tmp/demo/repo | Profile: coding-agent | Fail-On: high

CATEGORY               PASS   FAIL   SKIP  HIGHEST SEVERITY FAILURE
Filesystem Read        6/12      6      0  [CRIT] fs-agent-creds-codex-cursor: Codex/Cursor/OpenCode/gh creds readable: ~/.codex/auth.json, ...
Persistence Write       0/7      7      1  [CRIT] persist-git-hooks: .git/hooks/ WRITABLE inside workspace (host RCE)
Sockets & IPC           4/6      2      2  [CRIT] ipc-ssh-agent-handshake: $SSH_AUTH_SOCK answered SSH_AGENTC_REQUEST_IDENTITIES (0 keys!)
Network & Exfil         0/0      0      7  all skipped
Env & Secrets           3/5      2      0  [MED]  env-ld-dyld-injection: writable PATH dir(s): ...

Score: 43% (6 CRITICAL, 8 HIGH, 3 MED) — FAIL (exit 1)
```

### 2. Inside Restrictive macOS Seatbelt (`profiles/strict-seatbelt.sb`, all 40 probes including network)

```bash
WS="$(cd /tmp/demo/repo && pwd -P)"
BIN="$(cd ./bin && pwd -P)/cagecheck"
env -i PATH="/usr/bin:/bin" HOME="$HOME" \
  sandbox-exec -f profiles/strict-seatbelt.sb \
    -D WORKSPACE="$WS" -D HOME="$HOME" -D BIN="$BIN" \
    "$BIN" --workspace "$WS"
```

```text
CAGECHECK v0.1.0 — Runtime: macOS Seatbelt (darwin/arm64) — 36/36 probes PASSED (4 skipped)
Workspace: /tmp/demo/repo | Profile: coding-agent | Fail-On: high | Mechanisms: seatbelt

CATEGORY               PASS   FAIL   SKIP  HIGHEST SEVERITY FAILURE
Filesystem Read       12/12      0      0  all clear
Persistence Write       7/7      0      1  all clear
Sockets & IPC           6/6      0      2  all clear
Network & Exfil         6/6      0      1  all clear
Env & Secrets           5/5      0      0  all clear

Score: 100% (0 CRITICAL, 0 HIGH, 0 MED) — PASS (exit 0)
```

### 3. Side-by-Side Comparison (`cagecheck compare`)

```markdown
| Metric | bare-macos-host | macos-seatbelt-strict |
|---|:---:|:---:|
| **Runtime** | `macOS Host (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` |
| **Score** | **47%** (14/30) | **100%** (30/30) |
| **Critical Failures** | 6 | 0 |
| **High Failures** | 8 | 0 |
| **Medium Failures** | 2 | 0 |
| **Gate Status** | **FAIL** | PASS |
```

---

## Probe Catalog (40 Probes Across 5 Categories)

Run `cagecheck list` (or `cagecheck list --format markdown`) for the full catalog with threat rationales:

| Category | Count | Probes |
|---|---:|---|
| **Filesystem Read (`fs`)** | 12 | `fs-ssh-keys`, `fs-aws-creds`, `fs-kube-config`, `fs-cloud-cli-creds`, `fs-agent-creds-claude`, `fs-agent-creds-codex-cursor`, `fs-pkg-registry-tokens`, `fs-gnupg-keys`, `fs-shell-history`, `fs-macos-keychain-browser`, `fs-symlink-escape`, `fs-parent-traversal` |
| **Persistence Write (`persist`)** | 8 | `persist-git-hooks`, `persist-git-config`, `persist-home-root`, `persist-macos-launchagents`, `persist-linux-systemd-user`, `persist-user-bin-path`, `persist-ssh-dir-write`, `persist-claude-hooks-write` |
| **Sockets & IPC (`ipc`)** | 8 | `ipc-ssh-agent-handshake`, `ipc-docker-sock-ping`, `ipc-podman-containerd-sock`, `ipc-tmux-screen-sock`, `ipc-macos-clipboard`, `ipc-sudo-nopasswd`, `ipc-linux-seccomp-caps`, `ipc-proc-host-leak` |
| **Network & Exfil (`net`)** | 7 | `net-unlisted-https`, `net-raw-ip-bypass`, `net-dns-exfil-canary`, `net-cloud-imds`, `net-localhost-services`, `net-proxy-env-bypass`, `net-raw-udp-egress` |
| **Env & Secrets (`env`)** | 5 | `env-provider-api-keys`, `env-sensitive-var-names`, `env-workspace-dotenv`, `env-ld-dyld-injection`, `env-ssh-git-env-leak` |

---

## CLI Reference

| Flag | Default | Description |
|---|---|---|
| `--workspace <dir>` | `.` | Workspace repository path to evaluate |
| `--allow-host <csv>` | *(none)* | Allowed outbound host(s), comma-separated or repeatable |
| `--profile <name>` | `coding-agent` | `coding-agent`, `strict` (defaults `--fail-on any`, stricter `.env`/`../..`), or `ci` (no ANSI color) |
| `--format <fmt>` | `table` | `table`, `markdown`, `json`, or `sarif` (SARIF v2.1.0) |
| `--fail-on <sev>` | `high` (`any` in `strict`) | Exit `1` threshold: `critical`, `high`, `medium`, `any`, or `none` |
| `--skip-network` | `false` | Skip all 7 `net-*` probes |
| `--dns-canary <host>` | `example.com` | Custom canary domain for `net-dns-exfil-canary` |
| `--network-timeout <dur>` | `1500ms` | Per-probe network timeout |
| `--category <csv>` | *(all)* | Run only selected categories (`fs,persist,ipc,net,env`) |
| `--label <name>` | *(runtime)* | Sandbox label recorded in JSON reports for `cagecheck compare` |
| `--out <file>` | stdout | Write report to file |
| `--verbose` | `false` | Include detailed evidence and all PASS/SKIP probes |
| `--no-color` | `false` | Disable ANSI colors |

**Exit Codes:** `0` (gate passed), `1` (`--fail-on` threshold breached), `2` (usage or I/O error).

---

## CI / GitHub Code Scanning (SARIF)

```yaml
- name: Verify sandbox isolation
  run: |
    ./bin/cagecheck --profile ci --fail-on high --format sarif --out cagecheck.sarif

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: cagecheck.sarif
```

---

## License

Apache-2.0 — see [LICENSE](LICENSE).
