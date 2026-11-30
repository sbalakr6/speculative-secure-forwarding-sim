#!/usr/bin/env bash
# Two-server experiment matrix: every mode, REPS repetitions, then one comparison table.
#   sudo REPS=3 ./run_matrix_twohost.sh TRAFFIC_PREFIX
#   sudo MODES="ssf" HOLDS="250 500 1000 2000 5000" ./run_matrix_twohost.sh TRAFFIC_PREFIX   # gate-hold sweep
#   CALIB=runs/<id>-calib adds the "DUT added" column (direct-cable floor subtracted)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PREFIX=${1:?traffic prefix}
REPS=${REPS:-3}; MODES=${MODES:-"baseline inline ssf ssf-nogate"}; HOLDS=${HOLDS:-${HOLD_US:-2000}}
export OUTROOT=${OUTROOT:-$HERE/runs/matrix-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$OUTROOT"
for r in $(seq 1 "$REPS"); do
  for m in $MODES; do
    for h in $HOLDS; do
      echo "### rep $r mode $m hold $h"
      HOLD_US=$h "$HERE/run_twohost.sh" "$m" "$PREFIX" > "$OUTROOT/rep$r-$m-$h.log" 2>&1 || echo "run failed: see $OUTROOT/rep$r-$m-$h.log"
      sleep 3
    done
  done
done
args=(); [ -n "${CALIB:-}" ] && args=(--calib "$CALIB")
python3 "$HERE/analyze_twohost.py" "${args[@]}" "$OUTROOT"/*-* | tee "$OUTROOT/COMPARE.md"
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER": "$OUTROOT"
