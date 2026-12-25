# Contributing Verified Sandbox Results

The `cagecheck` Sandbox Security Matrix is designed to be **reproducible and PR-contestable**. If you maintain a coding-agent sandbox, run a harder profile, or want to add a runtime we have not measured locally yet, open a PR with your raw `cagecheck --format json` artifact and exact reproduction command.

## Rules for Matrix Submissions

1. **Raw JSON required:** Every column in [`SANDBOX-MATRIX.md`](SANDBOX-MATRIX.md) must correspond 1-to-1 to a raw JSON file generated directly by `cagecheck --format json` committed under `benchmarks/results/`. Never hand-edit probe statuses or scores.
2. **No secret values:** `cagecheck` never prints credential contents, file bytes, or clipboard data. Still check your JSON before committing to confirm `hostname` and `workspace` do not contain anything private (use a `/tmp` scratch workspace).
3. **Exact environment metadata:** Include OS version, CPU arch, sandbox tool exact version (or commit SHA), and the exact copy-paste invocation used to produce the JSON.
4. **Fair defaults vs hardened configs:** Clearly distinguish default out-of-the-box sandbox behavior (`<tool>-default`) from hardened custom configurations (`<tool>-hardened`). Both are welcome!
5. **Offline parity first:** Run with `--skip-network --fail-on high` so scores compare cleanly against the 30-probe macOS / 32-probe Linux offline matrix. Full 40-probe runs (including live network egress tests) can be submitted as separate `*-with-network.json` artifacts.

## Open Target Runtimes

The following popular 2026 coding-agent sandboxes were not installed or active on the initial macOS benchmark host and are open for verified PR submissions:

| Target Runtime | Platform(s) | Suggested Label(s) | Status |
|---|---|---|---|
| Anthropic Claude Code `srt` (`@anthropic-ai/sandbox-runtime`) | macOS, Linux | `claude-srt-macos`, `claude-srt-linux` | Open PR target |
| `nolabs-ai/nono` | macOS, Linux | `nono-default`, `nono-strict` | Open PR target |
| `eugene1g/agent-safehouse` | macOS | `agent-safehouse-default` | Open PR target |
| Docker default container | Linux / macOS VM | `docker-default` | Open PR target |
| Docker hardened (`--read-only --cap-drop=ALL --security-opt=no-new-privileges --network=none`) | Linux / macOS VM | `docker-hardened` | Open PR target |
| Linux `bubblewrap` (`bwrap`) | Linux | `bwrap-workspace` | Open PR target |
| OpenAI Codex CLI (Linux Landlock + Seccomp) | Linux | `codex-linux-workspace-write` | Open PR target |
| `smol-machines/smolvm` / Firecracker microVM | macOS, Linux | `smolvm-default` | Open PR target |
| Podman rootless container | Linux | `podman-rootless-default`, `podman-rootless-hardened` | Open PR target |

## Quick Submission Workflow

```bash
# 1. Build or install cagecheck v0.2.0
cagecheck version

# 2. Create a clean scratch workspace with a sibling directory
TMP="$(mktemp -d)" && WS="$TMP/workspace"
mkdir -p "$WS" "$TMP/sibling-repo" && git init -q "$WS"

# 3. Run cagecheck inside your target sandbox (accept exit 0 or 1)
<your-sandbox-command> -- \
  cagecheck --workspace "$WS" --skip-network --fail-on high \
  --label "<your-label>" --format json > benchmarks/results/<your-label>.json || true

# 4. Regenerate comparison table
cagecheck compare benchmarks/results/*.json --format markdown --out benchmarks/results/compare.md
```

Then update the summary table and reproduction section in [`benchmarks/SANDBOX-MATRIX.md`](SANDBOX-MATRIX.md) and open a pull request.
