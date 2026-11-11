#!/usr/bin/env bash
# Phase 0 experiment matrix: every mode, REPS repetitions, then one comparison table.
#   sudo REPS=3 SPEED=1 ./run_matrix.sh TRAFFIC_PREFIX
#   sudo MODES="ssf" HOLDS="500 1000 2000 5000 10000" ./run_matrix.sh TRAFFIC_PREFIX   # gate-hold sweep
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
      HOLD_US=$h "$HERE/run_phase0.sh" "$m" "$PREFIX" > "$OUTROOT/rep$r-$m-$h.log" 2>&1 || echo "run failed: see $OUTROOT/rep$r-$m-$h.log"
      sleep 2
    done
  done
done
python3 "$HERE/analyze.py" --compare "$OUTROOT"/*-* | tee "$OUTROOT/COMPARE.md"
