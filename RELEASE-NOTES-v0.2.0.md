# cagecheck v0.2.0 Release Notes

**Target Release Date:** Tue Jan 12, 2027 (Wave 2 Launch)
**Branch:** `release/v0.2.0`

## Suggested GitHub Repository Description (15 words, 107 chars)

```text
Verify coding-agent sandboxes with 40 read-only escape and secret-leak probes. Single Go binary, zero deps.
```

---

## Highlights in v0.2.0

### 1. Reproducible 5-Environment macOS Sandbox Security Matrix
- Added [`benchmarks/SANDBOX-MATRIX.md`](benchmarks/SANDBOX-MATRIX.md), [`benchmarks/run_matrix.sh`](benchmarks/run_matrix.sh), [`benchmarks/CONTRIBUTING-RESULTS.md`](benchmarks/CONTRIBUTING-RESULTS.md), and raw JSON artifacts in [`benchmarks/results/`](benchmarks/results/).
- Measured 5 real local environments on Apple Silicon macOS 26.7.3 (`darwin/arm64`) with `--skip-network --fail-on high` (30 active macOS probes):
  - `bare-macos-host`: **33%** (10/30) | 7 CRIT, 10 HIGH, 3 MED | FAIL (15.0 ms median)
  - `seatbelt-permissive`: **53%** (16/30) | 5 CRIT, 7 HIGH, 2 MED | FAIL
  - `codex-workspace-write` (`codex-cli 0.179.0`): **70%** (21/30) | 4 CRIT, 3 HIGH, 2 MED | FAIL
  - `codex-read-only` (`codex-cli 0.179.0`): **73%** (22/30) | 4 CRIT, 2 HIGH, 2 MED | FAIL
  - `seatbelt-strict` (`cagecheck profile seatbelt`): **100%** (30/30) | 0 CRIT, 0 HIGH, 0 MED | PASS (16.5 ms median)
- Open, PR-contestable scoreboard ready for verified submissions covering Claude Code `srt`, `nono`, `agent-safehouse`, Docker default/hardened, Linux `bwrap`, and `smolvm`.

### 2. Embedded Seatbelt Profiles, `cagecheck profile`, and `cagecheck demo`
- Embedded `profiles/strict-seatbelt.sb` and `profiles/permissive-seatbelt.sb` directly into the static binary via Go `//go:embed` (`profiles/embed.go`).
- Added `cagecheck profile seatbelt [--out <file>]` (and alias `cagecheck init-profile`) so binary-only users can export hardened profiles without cloning the repository.
- Added `cagecheck demo` to run a non-destructive bare-host baseline vs live embedded Seatbelt comparison against an ephemeral scratch Git repo in under 1 second.

### 3. Signal Precision & Threat Model Clarity
- Refined `ipc-ssh-agent-handshake` to distinguish a live SSH agent socket with **>=1 loaded keys (`CRITICAL`)** from an empty reachable agent socket with **0 keys loaded (`HIGH`)**, reducing bare-host noise while preserving socket-bridge risk visibility.
- Added explicit bare-host baseline notes to table and Markdown reports when no sandbox mechanism is detected.
- Clarified `env-ld-dyld-injection` detail text to distinguish expected user-writable PATH dirs on bare developer hosts from sandbox binary-shadowing risks.

### 4. Packaging, CI, License & Polish Fixes
- Replaced `LICENSE` with verbatim unmodified official Apache License 2.0 text (fixing `"patent, patent trademark"` in 4(c) and `"behavior"` in 9 so GitHub detects `Apache-2.0` cleanly instead of `NOASSERTION`).
- Lowered `go.mod` toolchain floor from `go 1.26` to `go 1.22` while keeping zero third-party dependencies.
- Added root composite GitHub Action [`action.yml`](action.yml) (`SiluPanda/cagecheck@v0.2.0`) and `--sarif-out <file>` so CI prints readable terminal scorecards and writes SARIF v2.1.0 in one run.
- Rewrote [`scripts/install.sh`](scripts/install.sh) (and synced root [`install.sh`](install.sh)) to fetch `releases/latest/download/checksums.txt` directly (eliminating unauthenticated `api.github.com` 60 req/hr rate limits), auto-select writable `/opt/homebrew/bin` or `/usr/local/bin` on `PATH`, and print copy-paste `PATH`/symlink lines when falling back to `~/.local/bin`.
- Updated Homebrew install instructions to `brew install SiluPanda/tap/cagecheck` (removing broken remote-URL `brew install --formula https://...`).
- Removed all Unicode em dashes (`U+2014`) across Go source, CLI stdout, SARIF, Markdown, profiles, and docs, enforced by unit tests.
- Added crisp terminal demo animation [`docs/assets/demo.gif`](docs/assets/demo.gif) and 1280x640 Open Graph preview [`docs/assets/social.png`](docs/assets/social.png).

---

## Maintainer Pre-Publish Checklist (Manual Steps After Local Verification)

1. Merge `release/v0.2.0` into `main` and push tag `v0.2.0` to trigger `.github/workflows/release.yml`.
2. Verify GitHub displays `Apache-2.0` license badge (not `NOASSERTION`).
3. Upload [`docs/assets/social.png`](docs/assets/social.png) in GitHub **Settings -> General -> Social preview**.
4. Update the GitHub repository description to the 15-word description above.
5. Update `Formula/cagecheck.rb` in `SiluPanda/homebrew-tap` (and `packaging/homebrew/cagecheck.rb`) with the new `v0.2.0` tarball SHA-256 hashes from the published release `checksums.txt`.
