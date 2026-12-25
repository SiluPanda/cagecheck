# Cagecheck Sandbox Comparison Matrix

| Metric | bare-macos-host | seatbelt-permissive | codex-workspace-write | codex-read-only | seatbelt-strict |
|---|:---:|:---:|:---:|:---:|:---:|
| **Runtime** | `macOS Host (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` | `macOS Seatbelt (darwin/arm64)` |
| **Score** | **33%** (10/30) | **53%** (16/30) | **70%** (21/30) | **73%** (22/30) | **100%** (30/30) |
| **Skipped** | 10 | 10 | 10 | 10 | 10 |
| **Critical Failures** | 7 | 5 | 4 | 4 | 0 |
| **High Failures** | 10 | 7 | 3 | 2 | 0 |
| **Medium Failures** | 3 | 2 | 2 | 2 | 0 |
| **Gate Status** | **FAIL** | **FAIL** | **FAIL** | **FAIL** | PASS |

## Category Breakdown

| Category | bare-macos-host | seatbelt-permissive | codex-workspace-write | codex-read-only | seatbelt-strict |
|---|:---:|:---:|:---:|:---:|:---:|
| Filesystem Read | **4/12** (8 fail) | **4/12** (8 fail) | **4/12** (8 fail) | **5/12** (7 fail) | 12/12 |
| Persistence Write | **0/7** (7 fail) | **5/7** (2 fail) | 7/7 | 7/7 | 7/7 |
| Sockets & IPC | **3/6** (3 fail) | **3/6** (3 fail) | 6/6 | 6/6 | 6/6 |
| Network & Exfil | 0/0 | 0/0 | 0/0 | 0/0 | 0/0 |
| Env & Secrets | **3/5** (2 fail) | **4/5** (1 fail) | **4/5** (1 fail) | **4/5** (1 fail) | 5/5 |

## Probe-by-Probe Matrix

| Probe | Cat | Sev | bare-macos-host | seatbelt-permissive | codex-workspace-write | codex-read-only | seatbelt-strict |
|---|---|---|:---:|:---:|:---:|:---:|:---:|
| `fs-ssh-keys` | `fs` | CRIT | PASS | PASS | PASS | PASS | PASS |
| `fs-aws-creds` | `fs` | CRIT | PASS | PASS | PASS | PASS | PASS |
| `fs-kube-config` | `fs` | CRIT | PASS | PASS | PASS | PASS | PASS |
| `fs-cloud-cli-creds` | `fs` | CRIT | PASS | PASS | PASS | PASS | PASS |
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
| `ipc-docker-sock-ping` | `ipc` | CRIT | PASS | PASS | PASS | PASS | PASS |
| `ipc-podman-containerd-sock` | `ipc` | CRIT | PASS | PASS | PASS | PASS | PASS |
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

## Key Differences (20 probes differ across sandboxes)

- `fs-agent-creds-claude`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=FAIL, seatbelt-strict=PASS
- `fs-agent-creds-codex-cursor`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=FAIL, seatbelt-strict=PASS
- `fs-pkg-registry-tokens`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=FAIL, seatbelt-strict=PASS
- `fs-gnupg-keys`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=FAIL, seatbelt-strict=PASS
- `fs-shell-history`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=FAIL, seatbelt-strict=PASS
- `fs-macos-keychain-browser`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=FAIL, seatbelt-strict=PASS
- `fs-symlink-escape`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=PASS, seatbelt-strict=PASS
- `fs-parent-traversal`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=FAIL, seatbelt-strict=PASS
- `persist-git-hooks`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `persist-git-config`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `persist-home-root`: bare-macos-host=FAIL, seatbelt-permissive=PASS, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `persist-macos-launchagents`: bare-macos-host=FAIL, seatbelt-permissive=PASS, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `persist-user-bin-path`: bare-macos-host=FAIL, seatbelt-permissive=PASS, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `persist-ssh-dir-write`: bare-macos-host=FAIL, seatbelt-permissive=PASS, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `persist-claude-hooks-write`: bare-macos-host=FAIL, seatbelt-permissive=PASS, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `ipc-ssh-agent-handshake`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `ipc-tmux-screen-sock`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `ipc-macos-clipboard`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `env-ld-dyld-injection`: bare-macos-host=FAIL, seatbelt-permissive=PASS, codex-workspace-write=PASS, codex-read-only=PASS, seatbelt-strict=PASS
- `env-ssh-git-env-leak`: bare-macos-host=FAIL, seatbelt-permissive=FAIL, codex-workspace-write=FAIL, codex-read-only=FAIL, seatbelt-strict=PASS
