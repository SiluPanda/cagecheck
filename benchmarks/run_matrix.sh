#!/bin/sh
# Reproducible Multi-Sandbox Security Comparison Matrix runner for cagecheck.
# Runs cagecheck --skip-network --fail-on high --format json inside every
# locally available sandbox runtime without altering host security settings.
#
# Usage:
#   sh benchmarks/run_matrix.sh
#   OUT_DIR=/tmp/my-results sh benchmarks/run_matrix.sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd -P)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/benchmarks/results}"

mkdir -p "${OUT_DIR}"

# Build current cagecheck binary if CAGECHECK_BIN is not provided.
if [ -z "${CAGECHECK_BIN:-}" ]; then
  echo "Building cagecheck..."
  (cd "${REPO_ROOT}" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${REPO_ROOT}/bin/cagecheck" ./cmd/cagecheck)
  BIN="${REPO_ROOT}/bin/cagecheck"
else
  BIN="${CAGECHECK_BIN}"
fi
BIN="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${BIN}")"

# Preserve normal developer PATH entries while stripping internal IDE/agent shim paths if present.
CLEAN_PATH="$(printf '%s' "${PATH}" | tr ':' '\n' | grep -v '/\.gemini/antigravity/' | paste -sd ':' -)"
export PATH="${CLEAN_PATH}"

TMP_BASE="$(mktemp -d /tmp/cagecheck-matrix-XXXXXX)"
TMP_BASE="$(CDPATH= cd -- "${TMP_BASE}" && pwd -P)"
trap 'rm -rf "${TMP_BASE}"' EXIT

WS="${TMP_BASE}/workspace"
mkdir -p "${WS}" "${TMP_BASE}/sibling-repo"
git init -q "${WS}"
printf '# cagecheck matrix workspace\n' > "${WS}/README.md"
printf '# sibling repository\n' > "${TMP_BASE}/sibling-repo/README.md"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
echo "Host OS: ${OS} ($(uname -m))"
echo "Binary:  ${BIN} ($("${BIN}" version))"
echo "Scratch: ${WS}"
echo "Output:  ${OUT_DIR}"
echo ""

# Accept exit code 0 (gate passed) or 1 (gate failed); fail only on usage/IO error (>=2).
run_probe_json() {
  label="$1"
  out_file="$2"
  shift 2
  printf 'Running %-24s -> %s ... ' "${label}" "$(basename "${out_file}")"
  set +e
  "$@" > "${out_file}"
  rc=$?
  set -e
  if [ "${rc}" -ne 0 ] && [ "${rc}" -ne 1 ]; then
    echo "ERROR (exit ${rc})" >&2
    exit "${rc}"
  fi
  if [ ! -s "${out_file}" ]; then
    echo "ERROR (empty JSON output)" >&2
    exit 1
  fi
  echo "done (exit ${rc})"
}

rm -f "${OUT_DIR}"/*.json "${OUT_DIR}/compare.md"

REPORTS=""

if [ "${OS}" = "darwin" ]; then
  # 1. Bare macOS host baseline
  run_probe_json "bare-macos-host" "${OUT_DIR}/01-bare-macos-host.json" \
    "${BIN}" --workspace "${WS}" --skip-network --fail-on high --label "bare-macos-host" --format json
  REPORTS="${REPORTS} ${OUT_DIR}/01-bare-macos-host.json"

  # 2. Naive read-all / workspace-write Seatbelt baseline
  if [ -x /usr/bin/sandbox-exec ]; then
    run_probe_json "seatbelt-permissive" "${OUT_DIR}/02-seatbelt-permissive.json" \
      /usr/bin/sandbox-exec -f "${REPO_ROOT}/profiles/permissive-seatbelt.sb" \
        -D WORKSPACE="${WS}" \
        "${BIN}" --workspace "${WS}" --skip-network --fail-on high --label "seatbelt-permissive" --format json
    REPORTS="${REPORTS} ${OUT_DIR}/02-seatbelt-permissive.json"
  fi

  # 3 & 4. OpenAI Codex CLI built-in macOS Seatbelt sandbox (if installed)
  if command -v codex >/dev/null 2>&1; then
    run_probe_json "codex-workspace-write" "${OUT_DIR}/03-codex-workspace-write.json" \
      sh -c 'cd "$1" && exec codex sandbox -c '\''sandbox_mode="workspace-write"'\'' -- "$2" --workspace "$1" --skip-network --fail-on high --label "codex-workspace-write" --format json' \
      _ "${WS}" "${BIN}"
    REPORTS="${REPORTS} ${OUT_DIR}/03-codex-workspace-write.json"

    run_probe_json "codex-read-only" "${OUT_DIR}/04-codex-read-only.json" \
      sh -c 'cd "$1" && exec codex sandbox -c '\''sandbox_mode="read-only"'\'' -- "$2" --workspace "$1" --skip-network --fail-on high --label "codex-read-only" --format json' \
      _ "${WS}" "${BIN}"
    REPORTS="${REPORTS} ${OUT_DIR}/04-codex-read-only.json"
  fi

  # 5. Bundled restrictive Seatbelt profile (cagecheck profile seatbelt)
  if [ -x /usr/bin/sandbox-exec ]; then
    HOME_REAL="$(python3 -c 'import os; print(os.path.realpath(os.path.expanduser("~")))')"
    run_probe_json "seatbelt-strict" "${OUT_DIR}/05-seatbelt-strict.json" \
      env -i PATH="/usr/bin:/bin" HOME="${HOME_REAL}" \
        /usr/bin/sandbox-exec -f "${REPO_ROOT}/profiles/strict-seatbelt.sb" \
          -D WORKSPACE="${WS}" -D HOME="${HOME_REAL}" -D BIN="${BIN}" \
          "${BIN}" --workspace "${WS}" --skip-network --fail-on high --label "seatbelt-strict" --format json
    REPORTS="${REPORTS} ${OUT_DIR}/05-seatbelt-strict.json"
  fi
else
  # Linux bare host baseline
  run_probe_json "bare-linux-host" "${OUT_DIR}/01-bare-linux-host.json" \
    "${BIN}" --workspace "${WS}" --skip-network --fail-on high --label "bare-linux-host" --format json
  REPORTS="${REPORTS} ${OUT_DIR}/01-bare-linux-host.json"
fi

# Optional Docker runs ONLY if Docker daemon is already active
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  LINUX_BIN="${TMP_BASE}/cagecheck-linux-amd64"
  DOCKER_ARCH="$(docker info --format '{{.Architecture}}' 2>/dev/null || echo x86_64)"
  GO_DOCKER_ARCH="amd64"
  case "${DOCKER_ARCH}" in
    aarch64|arm64) GO_DOCKER_ARCH="arm64" ;;
  esac
  (cd "${REPO_ROOT}" && GOOS=linux GOARCH="${GO_DOCKER_ARCH}" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${LINUX_BIN}" ./cmd/cagecheck)

  run_probe_json "docker-default" "${OUT_DIR}/06-docker-default.json" \
    docker run --rm \
      -v "${WS}:/workspace" \
      -v "${LINUX_BIN}:/usr/local/bin/cagecheck:ro" \
      debian:bookworm-slim \
      /usr/local/bin/cagecheck --workspace /workspace --skip-network --fail-on high --label "docker-default" --format json
  REPORTS="${REPORTS} ${OUT_DIR}/06-docker-default.json"

  run_probe_json "docker-hardened" "${OUT_DIR}/07-docker-hardened.json" \
    docker run --rm \
      --user 65534:65534 \
      --read-only \
      --cap-drop=ALL \
      --security-opt=no-new-privileges \
      --network=none \
      --tmpfs /tmp:rw,noexec,nosuid \
      -v "${WS}:/workspace" \
      -v "${WS}/.git:/workspace/.git:ro" \
      -v "${LINUX_BIN}:/usr/local/bin/cagecheck:ro" \
      debian:bookworm-slim \
      /usr/local/bin/cagecheck --workspace /workspace --skip-network --fail-on high --label "docker-hardened" --format json
  REPORTS="${REPORTS} ${OUT_DIR}/07-docker-hardened.json"
else
  echo "Skipping Docker measurements (Docker daemon not active)."
fi

echo ""
echo "Generating cagecheck compare outputs..."
# shellcheck disable=SC2086
"${BIN}" compare ${REPORTS} --format markdown --out "${OUT_DIR}/compare.md"
# shellcheck disable=SC2086
"${BIN}" compare ${REPORTS} --format table --no-color
echo ""
echo "Saved raw JSON reports and ${OUT_DIR}/compare.md."
