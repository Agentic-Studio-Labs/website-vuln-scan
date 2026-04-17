#!/usr/bin/env bash
# run_nikto.sh — run Nikto against a target and write raw output to $RUN_DIR/raw.
#
# Usage: run_nikto.sh <target-url> <run-dir>
#
# Exit behaviour:
#   0 — scan completed (including "nothing found")
#   10 — Nikto not installed; prints install hint and exits cleanly so the
#        orchestrator can continue with the other scanners
#   20 — scan timed out; partial output left on disk
#   other — unexpected error

set -u -o pipefail

TARGET="${1:-}"
RUN_DIR="${2:-}"
TIMEOUT_SECONDS="${PENTEST_TIMEOUT:-600}"

if [[ -z "$TARGET" || -z "$RUN_DIR" ]]; then
  echo "usage: run_nikto.sh <target-url> <run-dir>" >&2
  exit 64
fi

if ! command -v nikto >/dev/null 2>&1; then
  cat >&2 <<'EOF'
[nikto] not installed. Install with:
  macOS:  brew install nikto
  Debian: sudo apt install nikto
  Git:    git clone https://github.com/sullo/nikto && cd nikto/program && ./nikto.pl -Version
Skipping Nikto; other scanners will still run.
EOF
  exit 10
fi

RAW_DIR="$RUN_DIR/raw"
mkdir -p "$RAW_DIR"
OUT_XML="$RAW_DIR/nikto.xml"
OUT_LOG="$RAW_DIR/nikto.log"

echo "[nikto] scanning $TARGET (timeout ${TIMEOUT_SECONDS}s)"
# -ask no: don't prompt for update on first run
# -Format xml: structured output for the parser
# -nointeractive: die rather than prompt
# -Tuning x 6: skip DoS-ish checks; we're doing passive recon
if command -v timeout >/dev/null 2>&1; then
  TIMEOUT_CMD=(timeout --preserve-status "$TIMEOUT_SECONDS")
else
  TIMEOUT_CMD=()
fi

"${TIMEOUT_CMD[@]}" nikto \
  -h "$TARGET" \
  -Format xml \
  -output "$OUT_XML" \
  -ask no \
  -nointeractive \
  -Tuning x 6 \
  2>&1 | tee "$OUT_LOG"
RC=${PIPESTATUS[0]}

if [[ $RC -eq 124 ]]; then
  echo "[nikto] timed out after ${TIMEOUT_SECONDS}s; partial output in $OUT_XML" >&2
  exit 20
fi

exit "$RC"
