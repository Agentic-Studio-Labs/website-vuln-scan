#!/usr/bin/env bash
# run_zap_baseline.sh — run OWASP ZAP baseline scan via Docker.
#
# Usage: run_zap_baseline.sh <target-url> <run-dir>
#
# The baseline scan is spider + passive only. ZAP does NOT send attack payloads
# in this mode — it just observes responses as it crawls. Safe for production
# sites you control (though still courteous to run off-hours).
#
# Exit codes match run_nikto.sh:
#   0  — clean
#   10 — Docker not installed / not running
#   20 — timed out
#   2  — ZAP exited non-zero because it found warnings/fails (this is normal;
#        we still produce a report)

set -u -o pipefail

TARGET="${1:-}"
RUN_DIR="${2:-}"
TIMEOUT_SECONDS="${PENTEST_TIMEOUT:-600}"
ZAP_IMAGE="${ZAP_IMAGE:-zaproxy/zap-stable}"

if [[ -z "$TARGET" || -z "$RUN_DIR" ]]; then
  echo "usage: run_zap_baseline.sh <target-url> <run-dir>" >&2
  exit 64
fi

if ! command -v docker >/dev/null 2>&1; then
  cat >&2 <<'EOF'
[zap] docker not installed. ZAP baseline requires Docker.
  macOS:  brew install --cask docker  (then start Docker.app)
  Linux:  follow https://docs.docker.com/engine/install/
After install, pull the image once:
  docker pull zaproxy/zap-stable
Skipping ZAP; other scanners will still run.
EOF
  exit 10
fi

if ! docker info >/dev/null 2>&1; then
  echo "[zap] docker is installed but the daemon isn't running. Start Docker and retry." >&2
  exit 10
fi

RAW_DIR="$RUN_DIR/raw"
mkdir -p "$RAW_DIR"

# ZAP writes reports into /zap/wrk inside the container — we bind that to RAW_DIR.
# The absolute path matters for the bind mount.
ABS_RAW_DIR="$(cd "$RAW_DIR" && pwd)"

OUT_JSON="zap-baseline.json"
OUT_HTML="zap-baseline.html"
OUT_MD="zap-baseline.md"

echo "[zap] running baseline scan against $TARGET (timeout ${TIMEOUT_SECONDS}s)"

if command -v timeout >/dev/null 2>&1; then
  TIMEOUT_CMD=(timeout --preserve-status "$TIMEOUT_SECONDS")
else
  TIMEOUT_CMD=()
fi

# -I: do not return non-zero on warnings (we still want the report written)
# -j: use the AJAX spider in addition to the classic spider
# Note: on Linux you may need --user $(id -u):$(id -g) so written files aren't
# owned by root. macOS Docker Desktop handles this automatically.
USER_FLAG=()
if [[ "$(uname -s)" == "Linux" ]]; then
  USER_FLAG=(--user "$(id -u):$(id -g)")
fi

"${TIMEOUT_CMD[@]}" docker run --rm \
  "${USER_FLAG[@]}" \
  -v "$ABS_RAW_DIR:/zap/wrk/:rw" \
  "$ZAP_IMAGE" \
  zap-baseline.py \
    -t "$TARGET" \
    -J "$OUT_JSON" \
    -w "$OUT_MD" \
    -r "$OUT_HTML" \
    -I
RC=$?

if [[ $RC -eq 124 ]]; then
  echo "[zap] timed out after ${TIMEOUT_SECONDS}s; partial output in $ABS_RAW_DIR" >&2
  exit 20
fi

# ZAP exit codes: 0 = clean, 1 = fail threshold hit, 2 = warnings. 0/1/2 are all "ran successfully."
if [[ $RC -eq 0 || $RC -eq 1 || $RC -eq 2 ]]; then
  exit 0
fi

echo "[zap] exited with unexpected code $RC" >&2
exit "$RC"
