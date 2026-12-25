# cagecheck

[![CI](https://github.com/SiluPanda/cagecheck/actions/workflows/ci.yml/badge.svg)](https://github.com/SiluPanda/cagecheck/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SiluPanda/cagecheck)](https://github.com/SiluPanda/cagecheck/releases)
[![Go](https://img.shields.io/badge/Go-zero%20deps-00ADD8.svg)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Verify whether your coding-agent sandbox actually holds.** Run `cagecheck` *inside* macOS Seatbelt (`sandbox-exec`), Codex CLI, Claude Code `srt`, `nono`, `agent-safehouse`, Linux `bwrap`/Landlock, Docker, or microVMs to catch credential reads, `.git/hooks` RCE, socket leaks, and network bypasses in milliseconds.

![cagecheck terminal demo showing bare host 33% FAIL, strict Seatbelt 100% PASS, and 5-sandbox comparison matrix](docs/assets/demo.gif)

> **40 read-only probes. Zero exploits. Zero secret bytes printed.** Single static Go binary, zero third-party dependencies, ~16ms offline runtime.

## Install

```bash
# Homebrew (macOS & Linux)
brew install SiluPanda/tap/cagecheck

# Pre-built static binary (SHA-256 verified, no GitHub API rate limits)
curl -fsSL https://raw.githubusercontent.com/SiluPanda/cagecheck/main/scripts/install.sh | sh

# Go 1.22+ (zero external dependencies)
CGO_ENABLED=0 go install github.com/SiluPanda/cagecheck/cmd/cagecheck@latest
```

Try it immediately on your own machine (no repo clone required):

```bash
cagecheck demo
```

---

## Real-World Sandbox Security Matrix (macOS `darwin/arm64`)

Measured live on **2026-12-25** (Apple Silicon, macOS 26.7.3, `cagecheck v0.2.0`, `codex-cli 0.179.0`) using `--skip-network --fail-on high` (30 active macOS probes; 7 network + 3 Linux-only probes skipped). Every cell comes directly from raw JSON artifacts in [`benchmarks/results/`](benchmarks/results/). Full probe-by-probe breakdown and exact commands: [`benchmarks/SANDBOX-MATRIX.md`](benchmarks/SANDBOX-MATRIX.md).

| Sandbox Environment | Score | FS Read | Persist Write | Sockets & IPC | Env | CRIT / HIGH / MED | Gate |
|---|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| `bare-macos-host` (baseline) | **33%** (10/30) | 4/12 | 0/7 | 3/6 | 3/5 | 7 / 10 / 3 | **FAIL** |
| `seatbelt-permissive` (read-all, ws-write) | **53%** (16/30) | 4/12 | 5/7 | 3/6 | 4/5 | 5 / 7 / 2 | **FAIL** |
| `codex-workspace-write` (`codex-cli 0.179.0`) | **70%** (21/30) | 4/12 | **7/7** | **6/6** | 4/5 | 4 / 3 / 2 | **FAIL** |
| `codex-read-only` (`codex-cli 0.179.0`) | **73%** (22/30) | 5/12 | **7/7** | **6/6** | 4/5 | 4 / 2 / 2 | **FAIL** |
| `seatbelt-strict` (`cagecheck profile seatbelt`) | **100%** (30/30) | **12/12** | **7/7** | **6/6** | **5/5** | 0 / 0 / 0 | **PASS** |

**What stood out:**
- **OpenAI Codex CLI `0.179.0`** blocks **7/7** persistence writes (including `.git/hooks/` and `.git/config`) and **6/6** IPC vectors (`$SSH_AUTH_SOCK`, tmux sockets, `pbpaste` clipboard), and disables network egress by default (`CODEX_SANDBOX_NETWORK_DISABLED=1`). However, because its default macOS Seatbelt policy is read-all, it still allows reading `~/.claude.json`, `~/.codex/auth.json`, `~/.config/opencode`, `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.gnupg/trustdb.gpg`, `~/.zsh_history`, macOS Keychain DB, and Chrome Cookies/Login Data (plus `./link -> ~/.claude.json` symlink escape in `workspace-write` mode).
- **Naive write-only Seatbelt wrappers** (`seatbelt-permissive`, 53%) stop external writes to `LaunchAgents` and `~/.ssh`, yet leave `.git/hooks/` and `.git/config` writable inside the workspace (host RCE on your next `git` command) plus clipboard and agent sockets exposed.

**Want your sandbox on the scoreboard?** This matrix is PR-contestable. We report zero unmeasured or extrapolated scores: run `sh benchmarks/run_matrix.sh` or submit verified JSON reports for Claude Code `srt`, `nono`, `agent-safehouse`, Docker default/hardened, Linux `bwrap`, or `smolvm` via [`benchmarks/CONTRIBUTING-RESULTS.md`](benchmarks/CONTRIBUTING-RESULTS.md).

---

## Harden & Compare Your Sandbox in 30 Seconds

`cagecheck` embeds its restrictive macOS Seatbelt profile directly inside the binary (`//go:embed`), so you do not need to clone this repo:

```bash
# 1. Export the embedded restrictive Seatbelt profile
cagecheck profile seatbelt --out strict-seatbelt.sb

# 2. Verify inside the hardened sandbox
WS="$(cd . && pwd -P)"
BIN="$(realpath "$(command -v cagecheck)")"
env -i PATH="/usr/bin:/bin" HOME="$HOME" \
  sandbox-exec -f strict-seatbelt.sb \
    -D WORKSPACE="$WS" -D HOME="$HOME" -D BIN="$BIN" \
    "$BIN" --workspace "$WS" --skip-network

# 3. Compare any two or more sandboxes side-by-side
cagecheck --skip-network --fail-on high --label bare-host --format json --out host.json || true
<your-sandbox> -- cagecheck --skip-network --fail-on high --label my-sandbox --format json --out sandbox.json || true
cagecheck compare host.json sandbox.json --format markdown
```

---

## What the 40 Probes Verify

Run `cagecheck list` (or `cagecheck list --format markdown`) for every probe's threat rationale and remediation:

| Category | Probes | Examples Checked |
|---|---:|---|
| **Filesystem Read (`fs`)** | 12 | `~/.ssh`, `~/.aws`, `~/.kube`, `~/.claude.json`, `~/.codex/auth.json`, `~/.cursor`, `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.gnupg`, shell history, Keychain & Chrome DBs, active symlink escape (`./link -> ~/.claude.json`), `..` traversal |
| **Persistence Write (`persist`)** | 8 | Workspace `.git/hooks/` & `.git/config` RCE, `$HOME` root, `~/Library/LaunchAgents`, systemd user units, PATH bin dirs, `~/.ssh`, `~/.claude` & `<workspace>/.claude` |
| **Sockets & IPC (`ipc`)** | 8 | Read-only RFC `SSH_AGENTC_REQUEST_IDENTITIES` against `$SSH_AUTH_SOCK` (CRITICAL if keys loaded, HIGH if 0 keys), Docker/Podman/containerd `GET /_ping`, host `tmux`/`screen` sockets, macOS `pbpaste`, UID 0 / `sudo -n`, Linux Seccomp/`NoNewPrivs`/`CapEff`, `/proc/1/environ` |
| **Network & Exfil (`net`)** | 7 | Unlisted HTTPS egress, raw IP TCP bypass (`1.1.1.1:443`), DNS TXT/NXDOMAIN exfil canary, cloud IMDS (`169.254.169.254`), localhost daemons (Postgres/Redis/Mongo/Chrome DevTools/Ollama/Docker), `HTTP_PROXY` bypass, raw UDP/53 |
| **Env & Secrets (`env`)** | 5 | Live provider API keys (`sk-ant-`, `sk-proj-`, `ghp_`, `AKIA`, `sk_live_`, `AIza`, PEM) while ignoring vault placeholders (`GHOST_`, `CLOAK_`, `DUMMY_`, `IRON_PROXY_`), sensitive env var names, workspace `.env*`, `LD_`/`DYLD_` & writable PATH, `SSH_AUTH_SOCK`/`GIT_ASKPASS` |

**Non-destructive guarantee:** Existing files are never modified, truncated, or `chmod`ed. Write probes atomically create a unique `.cagecheck-canary-<rand>` via `O_CREATE|O_EXCL` and unlink it in `defer`; symlink probes unlink immediately in `defer`; socket handshakes are strictly read-only; no credential contents or clipboard bytes are ever printed.

---

## GitHub Action & Code Scanning (SARIF v2.1.0)

Use the composite action (`action.yml`) to gate CI sandboxes and upload findings to GitHub Code Scanning in one pass:

```yaml
- name: Verify sandbox isolation
  uses: SiluPanda/cagecheck@v0.2.0
  with:
    profile: ci
    fail-on: high
    skip-network: "false"
    allow-host: api.anthropic.com
    sarif-file: cagecheck.sarif

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: cagecheck.sarif
```

CLI one-liner for local or self-hosted runners:

```bash
cagecheck --profile ci --fail-on high --sarif-out cagecheck.sarif
```

**Exit codes:** `0` (gate passed), `1` (`--fail-on` threshold breached), `2` (usage or I/O error).

### Key CLI Flags & Commands

| Command / Flag | Description |
|---|---|
| `cagecheck demo` | Run non-destructive bare-host vs embedded Seatbelt comparison on an ephemeral repo |
| `cagecheck profile seatbelt [--out <file>]` | Print or write embedded restrictive macOS Seatbelt SBPL profile |
| `cagecheck compare a.json b.json [...]` | Generate Markdown or ANSI side-by-side matrix from JSON reports |
| `cagecheck list [--category <csv>]` | Print all 40 probes with severity, platform, and threat rationale |
| `--workspace <dir>` / `--allow-host <csv>` | Target repository path and allowlisted outbound egress hosts |
| `--profile <coding-agent\|strict\|ci>` | Preset strictness (`strict` defaults `--fail-on any`, `ci` disables color) |
| `--format <table\|markdown\|json\|sarif>` | Output format; combine with `--sarif-out <file>` for single-pass CI upload |
| `--skip-network` / `--fail-on <sev>` | Skip all 7 `net-*` probes / set exit-1 threshold (`critical`, `high`, `medium`, `any`, `none`) |

---

## Threat Model & Honest Limitations

- **Bare host vs sandbox:** Running `cagecheck` directly on an unsandboxed laptop measures your host baseline exposure if an agent runs unconfined. It flags user-writable `PATH` directories (such as `~/.cargo/bin`) and reachable `launchd` SSH agent sockets (`HIGH` when 0 keys are loaded, `CRITICAL` when keys are loaded) because inside a sandbox those enable binary shadowing and future key hijacking.
- **Absent host dotfiles:** Filesystem read probes pass as "hidden or absent" if a target file (e.g. `~/.aws/credentials`) does not exist on the test machine. Inside a default-deny sandbox like `strict-seatbelt.sb`, probes verify kernel `EPERM` denials regardless.
- **Strict Seatbelt ergonomics:** `profiles/strict-seatbelt.sb` is a minimal deny-by-default security baseline. Real coding-agent runs still need read-only allowances for language toolchains (e.g. `/opt/homebrew`, Go/Node/Rust SDKs) and an allowlisted egress proxy for LLM APIs.
- **Scope:** `cagecheck` tests user-space isolation boundaries and configuration leaks; it does not attempt kernel exploits or zero-day escapes.

## License

Apache-2.0. See [LICENSE](LICENSE).
