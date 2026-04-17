#!/usr/bin/env bash
# run_nuclei.sh — run Nuclei against a target with the default template set.
#
# Usage: run_nuclei.sh <target-url> <run-dir>
#
# We deliberately stay on the default template set and do NOT enable
# intrusive categories (e.g., -tags intrusive). If the user wants broader
# coverage they can run nuclei themselves — this skill is about the safe
# default path.

set -u -o pipefail

TARGET="${1:-}"
RUN_DIR="${2:-}"
TIMEOUT_SECONDS="${PENTEST_TIMEOUT:-600}"

if [[ -z "$TARGET" || -z "$RUN_DIR" ]]; then
  echo "usage: run_nuclei.sh <target-url> <run-dir>" >&2
  exit 64
fi

if ! command -v nuclei >/dev/null 2>&1; then
  cat >&2 <<'EOF'
[nuclei] not installed. Install with:
  macOS:    brew install nuclei
  Go:       go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  Release:  https://github.com/projectdiscovery/nuclei/releases
After install, update templates once:
  nuclei -update-templates
Skipping Nuclei; other scanners will still run.
EOF
  exit 10
fi

RAW_DIR="$RUN_DIR/raw"
mkdir -p "$RAW_DIR"
OUT_JSONL="$RAW_DIR/nuclei.jsonl"
OUT_LOG="$RAW_DIR/nuclei.log"

echo "[nuclei] scanning $TARGET (timeout ${TIMEOUT_SECONDS}s)"

if command -v timeout >/dev/null 2>&1; then
  TIMEOUT_CMD=(timeout --preserve-status "$TIMEOUT_SECONDS")
else
  TIMEOUT_CMD=()
fi

# -jsonl: one finding per line, easy to stream-parse
# -silent: suppress the banner so logs stay clean
# -rl 50: rate-limit to 50 req/s so we're courteous
# -duc: don't prompt for template update (the user ran -update-templates themselves)
"${TIMEOUT_CMD[@]}" nuclei \
  -target "$TARGET" \
  -jsonl -output "$OUT_JSONL" \
  -silent \
  -rl 50 \
  -duc \
  2> >(tee "$OUT_LOG" >&2)
RC=$?

if [[ $RC -eq 124 ]]; then
  echo "[nuclei] timed out after ${TIMEOUT_SECONDS}s; partial output in $OUT_JSONL" >&2
  exit 20
fi

exit "$RC"
