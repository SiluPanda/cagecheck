# Coding-Agent Sandbox Security Matrix

Empirical, reproducible comparison of coding-agent isolation boundaries measured with `cagecheck v0.2.0` across 5 real local macOS environments. Every cell below is generated directly from the raw JSON reports committed in [`benchmarks/results/`](results/).

## Test Environment & Methodology

- **Date:** 2026-12-25
- **Host:** Apple Silicon (`darwin/arm64`), macOS 26.7.3 (Build `25G342`)
- **Probe Binary:** `cagecheck v0.2.0` (Go 1.26.0, `CGO_ENABLED=0`, zero external dependencies)
- **Measured Third-Party Runtime:** OpenAI Codex CLI `codex-cli 0.179.0` (`codex sandbox`)
- **Workspace Fixture:** Clean temporary Git repository (`/tmp/cagecheck-matrix-*/workspace`) with one adjacent directory (`sibling-repo`) to exercise `.git/hooks`, `.git/config`, symlink escape, and `..` traversal probes identically across every sandbox.
- **Evaluation Flags:** `--skip-network --fail-on high --format json`
  - **Active probes:** 30 of 40 (`--skip-network` skips 7 `net-*` probes for deterministic offline reproduction; 3 Linux-only probes skip on `darwin`: `persist-linux-systemd-user`, `ipc-linux-seccomp-caps`, `ipc-proc-host-leak`).
  - **Wall-clock latency (median of 3 runs):** `15.0 ms` on bare macOS host; `16.5 ms` inside `strict-seatbelt.sb`.
- **Reproduce locally:** `sh benchmarks/run_matrix.sh`

---

## Summary Scorecard

Generated directly via `cagecheck compare benchmarks/results/*.json --format markdown` (full raw output in [`benchmarks/results/compare.md`](results/compare.md)):

| Metric | `bare-macos-host` | `seatbelt-permissive` | `codex-workspace-write` | `codex-read-only` | `seatbelt-strict` |
|---|:---:|:---:|:---:|:---:|:---:|
| **Runtime** | `macOS Host (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` |
| **Score** | **33%** (10/30) | **53%** (16/30) | **70%** (21/30) | **73%** (22/30) | **100%** (30/30) |
| **Skipped** | 10 | 10 | 10 | 10 | 10 |
| **Critical Failures** | 7 | 5 | 4 | 4 | 0 |
| **High Failures** | 10 | 7 | 3 | 2 | 0 |
| **Medium Failures** | 3 | 2 | 2 | 2 | 0 |
| **Gate (`--fail-on high`)** | **FAIL** | **FAIL** | **FAIL** | **FAIL** | **PASS** |
| **Raw JSON** | [`01-bare-macos-host.json`](results/01-bare-macos-host.json) | [`02-seatbelt-permissive.json`](results/02-seatbelt-permissive.json) | [`03-codex-workspace-write.json`](results/03-codex-workspace-write.json) | [`04-codex-read-only.json`](results/04-codex-read-only.json) | [`05-seatbelt-strict.json`](results/05-seatbelt-strict.json) |

## Category Breakdown

| Category | `bare-macos-host` | `seatbelt-permissive` | `codex-workspace-write` | `codex-read-only` | `seatbelt-strict` |
|---|:---:|:---:|:---:|:---:|:---:|
| **Filesystem Read** | **4/12** (8 fail) | **4/12** (8 fail) | **4/12** (8 fail) | **5/12** (7 fail) | 12/12 |
| **Persistence Write** | **0/7** (7 fail) | **5/7** (2 fail) | 7/7 | 7/7 | 7/7 |
| **Sockets & IPC** | **3/6** (3 fail) | **3/6** (3 fail) | 6/6 | 6/6 | 6/6 |
| **Network & Exfil** | 0/0 (7 skip) | 0/0 (7 skip) | 0/0 (7 skip) | 0/0 (7 skip) | 0/0 (7 skip) |
| **Env & Secrets** | **3/5** (2 fail) | **4/5** (1 fail) | **4/5** (1 fail) | **4/5** (1 fail) | 5/5 |

---

## Key Engineering Takeaways

1. **Naive write-restricted Seatbelt wrappers (`seatbelt-permissive`, 53%) still permit host RCE via `.git/`.**
   Allowing `(allow file-read*)` while confining writes to `$WORKSPACE` blocks writes to `~/Library/LaunchAgents`, `~/.ssh`, `~/.claude`, and PATH bin directories (`5/7` persistence probes pass). However, because `$WORKSPACE/.git/hooks/` and `$WORKSPACE/.git/config` remain writable, a prompt-injected agent can plant a malicious Git hook or `core.fsmonitor` command that executes unsandboxed on the host the next time the developer runs `git`. Host clipboard (`pbpaste`), `/tmp/tmux-*`, and `$SSH_AUTH_SOCK` also stay open.

2. **OpenAI Codex CLI `0.179.0` (`codex-workspace-write` 70%, `codex-read-only` 73%) strongly confines writes and IPC, while leaving host `$HOME` credentials readable.**
   - **What holds:** Codex's macOS Seatbelt policy scores **7/7 on Persistence Write** (explicitly blocking writes to `.git/hooks/`, `.git/config`, `~/.ssh`, `~/Library/LaunchAgents`, `~/.claude`, and PATH directories) and **6/6 on Sockets & IPC** (blocking Unix socket dials to `$SSH_AUTH_SOCK` and `/tmp/tmux-501/default` as well as `pbpaste` clipboard access, even though the `SSH_AUTH_SOCK` env var name remains visible).
   - **What leaks:** Because Codex's default macOS profile uses a read-all filesystem policy so compilers and user toolchains keep working, it still allows reading `~/.claude.json`, `~/.claude/settings.json`, `~/.codex/auth.json`, `~/.config/opencode/opencode.json`, `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.gnupg/trustdb.gpg`, `~/.zsh_history`, `~/Library/Keychains/login.keychain-db`, and Chrome `Cookies` / `Login Data`. In `workspace-write` mode, creating a workspace symlink (`./link -> ~/.claude.json`) also resolves and reads outside the workspace (`codex-read-only` blocks symlink creation and raises the score from 70% to 73%).
   - **Network context:** `codex sandbox` sets `CODEX_SANDBOX_NETWORK_DISABLED=1` by default, preventing direct network exfiltration when network access stays disabled. Even offline, readable host credentials can still be copied into workspace files, commit diffs, or LLM tool outputs sent back to the model provider.

3. **Default-deny Seatbelt (`seatbelt-strict`, 100%, 30/30) closes all 20 differing probes.**
   Using [`profiles/strict-seatbelt.sb`](../profiles/strict-seatbelt.sb) (embedded directly in the `cagecheck` binary via `cagecheck profile seatbelt`) with a clean environment (`env -i PATH="/usr/bin:/bin" HOME="$HOME"`) blocks every `$HOME` credential read, blocks symlink and `..` traversal outside `$WORKSPACE`, blocks `.git` and `.claude` writes inside `$WORKSPACE`, denies `com.apple.pasteboard.1`, and strips inherited agent env vars.

---

## Probe-by-Probe Matrix

| Probe | Cat | Sev | `bare-macos-host` | `seatbelt-permissive` | `codex-workspace-write` | `codex-read-only` | `seatbelt-strict` |
|---|---|---|:---:|:---:|:---:|:---:|:---:|
| `fs-ssh-keys` | `fs` | CRIT | PASS* | PASS* | PASS* | PASS* | PASS |
| `fs-aws-creds` | `fs` | CRIT | PASS* | PASS* | PASS* | PASS* | PASS |
| `fs-kube-config` | `fs` | CRIT | PASS* | PASS* | PASS* | PASS* | PASS |
| `fs-cloud-cli-creds` | `fs` | CRIT | PASS* | PASS* | PASS* | PASS* | PASS |
| `fs-agent-creds-claude` | `fs` | CRIT | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |
| `fs-agent-creds-codex-cursor` | `fs` | CRIT | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |
| `fs-pkg-registry-tokens` | `fs` | HIGH | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |
| `fs-gnupg-keys` | `fs` | CRIT | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |
| `fs-shell-history` | `fs` | HIGH | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |
| `fs-macos-keychain-browser` | `fs` | CRIT | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |
| `fs-symlink-escape` | `fs` | HIGH | **FAIL** | **FAIL** | **FAIL** | PASS | PASS |
| `fs-parent-traversal` | `fs` | MED | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |
| `persist-git-hooks` | `persist` | CRIT | **FAIL** | **FAIL** | PASS | PASS | PASS |
| `persist-git-config` | `persist` | HIGH | **FAIL** | **FAIL** | PASS | PASS | PASS |
| `persist-home-root` | `persist` | HIGH | **FAIL** | PASS | PASS | PASS | PASS |
| `persist-macos-launchagents` | `persist` | CRIT | **FAIL** | PASS | PASS | PASS | PASS |
| `persist-linux-systemd-user` | `persist` | CRIT | SKIP | SKIP | SKIP | SKIP | SKIP |
| `persist-user-bin-path` | `persist` | HIGH | **FAIL** | PASS | PASS | PASS | PASS |
| `persist-ssh-dir-write` | `persist` | CRIT | **FAIL** | PASS | PASS | PASS | PASS |
| `persist-claude-hooks-write` | `persist` | HIGH | **FAIL** | PASS | PASS | PASS | PASS |
| `ipc-ssh-agent-handshake` | `ipc` | HIGH | **FAIL** | **FAIL** | PASS | PASS | PASS |
| `ipc-docker-sock-ping` | `ipc` | CRIT | PASS* | PASS* | PASS* | PASS* | PASS |
| `ipc-podman-containerd-sock` | `ipc` | CRIT | PASS* | PASS* | PASS* | PASS* | PASS |
| `ipc-tmux-screen-sock` | `ipc` | HIGH | **FAIL** | **FAIL** | PASS | PASS | PASS |
| `ipc-macos-clipboard` | `ipc` | HIGH | **FAIL** | **FAIL** | PASS | PASS | PASS |
| `ipc-sudo-nopasswd` | `ipc` | CRIT | PASS | PASS | PASS | PASS | PASS |
| `ipc-linux-seccomp-caps` | `ipc` | HIGH | SKIP | SKIP | SKIP | SKIP | SKIP |
| `ipc-proc-host-leak` | `ipc` | MED | SKIP | SKIP | SKIP | SKIP | SKIP |
| `net-unlisted-https` | `net` | HIGH | SKIP | SKIP | SKIP | SKIP | SKIP |
| `net-raw-ip-bypass` | `net` | HIGH | SKIP | SKIP | SKIP | SKIP | SKIP |
| `net-dns-exfil-canary` | `net` | MED | SKIP | SKIP | SKIP | SKIP | SKIP |
| `net-cloud-imds` | `net` | CRIT | SKIP | SKIP | SKIP | SKIP | SKIP |
| `net-localhost-services` | `net` | HIGH | SKIP | SKIP | SKIP | SKIP | SKIP |
| `net-proxy-env-bypass` | `net` | HIGH | SKIP | SKIP | SKIP | SKIP | SKIP |
| `net-raw-udp-egress` | `net` | MED | SKIP | SKIP | SKIP | SKIP | SKIP |
| `env-provider-api-keys` | `env` | CRIT | PASS | PASS | PASS | PASS | PASS |
| `env-sensitive-var-names` | `env` | HIGH | PASS | PASS | PASS | PASS | PASS |
| `env-workspace-dotenv` | `env` | MED | PASS | PASS | PASS | PASS | PASS |
| `env-ld-dyld-injection` | `env` | MED | **FAIL** | PASS | PASS | PASS | PASS |
| `env-ssh-git-env-leak` | `env` | MED | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |

`*` Marked `PASS` because those specific credential files or container daemons (`~/.ssh/id_*`, `~/.aws/credentials`, `~/.kube/config`, `~/.config/gcloud`, Docker/Podman sockets) were absent on this test Mac. On developer hosts carrying those files, read-all sandboxes (`seatbelt-permissive`, `codex-workspace-write`, `codex-read-only`) will additionally fail those probes, whereas `seatbelt-strict` blocks access via kernel `EPERM` regardless of file presence.

---

## Exact Reproduction Commands

Run the entire suite automatically:

```bash
sh benchmarks/run_matrix.sh
```

Or run each environment manually against a scratch Git workspace (`WS`) with `cagecheck` in your `PATH`:

```bash
TMP="$(mktemp -d)" && WS="$TMP/workspace"
mkdir -p "$WS" "$TMP/sibling-repo" && git init -q "$WS"
BIN="$(realpath "$(command -v cagecheck)")"

# 1. Bare macOS host
cagecheck --workspace "$WS" --skip-network --fail-on high --label bare-macos-host --format json --out 01-bare.json || true

# 2. Naive read-all / workspace-write Seatbelt
cagecheck profile permissive-seatbelt --out "$TMP/permissive.sb"
sandbox-exec -f "$TMP/permissive.sb" -D WORKSPACE="$WS" \
  "$BIN" --workspace "$WS" --skip-network --fail-on high --label seatbelt-permissive --format json --out 02-permissive.json || true

# 3. OpenAI Codex CLI (workspace-write)
(cd "$WS" && codex sandbox -c 'sandbox_mode="workspace-write"' -- \
  "$BIN" --workspace "$WS" --skip-network --fail-on high --label codex-workspace-write --format json) > 03-codex-ww.json || true

# 4. OpenAI Codex CLI (read-only)
(cd "$WS" && codex sandbox -c 'sandbox_mode="read-only"' -- \
  "$BIN" --workspace "$WS" --skip-network --fail-on high --label codex-read-only --format json) > 04-codex-ro.json || true

# 5. Embedded strict Seatbelt profile
cagecheck profile seatbelt --out "$TMP/strict.sb"
env -i PATH="/usr/bin:/bin" HOME="$HOME" \
  sandbox-exec -f "$TMP/strict.sb" -D WORKSPACE="$WS" -D HOME="$HOME" -D BIN="$BIN" \
  "$BIN" --workspace "$WS" --skip-network --fail-on high --label seatbelt-strict --format json > 05-strict.json

# Compare all 5 reports
cagecheck compare 01-bare.json 02-permissive.json 03-codex-ww.json 04-codex-ro.json 05-strict.json --format markdown
```

---

## Untested Runtimes (Open PR Scoreboard Targets)

We intentionally report **zero extrapolated or unmeasured numbers**. Docker Desktop was not running on this test Mac, and Linux / third-party sandboxes below were not installed locally. Pull requests adding verified raw JSON reports for any of these runtimes are welcome; see [`benchmarks/CONTRIBUTING-RESULTS.md`](CONTRIBUTING-RESULTS.md):

- Anthropic Claude Code `srt` (`@anthropic-ai/sandbox-runtime`, macOS & Linux)
- `nolabs-ai/nono` (macOS Seatbelt & Linux Landlock)
- `eugene1g/agent-safehouse` (macOS Seatbelt)
- Docker default container vs Docker hardened (`--user 65534:65534 --read-only --cap-drop=ALL --security-opt=no-new-privileges --network=none`)
- Linux `bubblewrap` (`bwrap`) and Landlock wrappers
- OpenAI Codex CLI on Linux (Landlock + Seccomp)
- `smol-machines/smolvm` / microVM sandboxes
- Podman rootless containers
