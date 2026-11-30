#!/usr/bin/env bash
# Unattended campaign for the revised evaluation (watermark gate, 5-frame detection, more venues).
# Run on server-1:  sudo ./run_campaign.sh [DATA_DIR]      (default ~/ssf-data)   progress: CAMPAIGN.log
#
# Every run uses one RX queue (RSS1=1) on B0 and A1 so frames keep wire order across flows, and a single
# Suricata worker with tpacket v2 for the off-path IDS (FIFO inspection, no 1 ms block timeout).
# The queue-0 interrupts move to CPU 16 on both servers (IRQ_CPU).
#   nasdaq  : baseline / ssf (per-frame detection) / ssf-k5 (5-frame detection) / inline   x1, 3 reps
#             baseline / ssf at x2, 3 reps;  2 baseline runs with the B0 tap for in-situ link delay
#   venues  : CME cash open, NYSE, IEX, Eurex (first 60 s of each capture window):
#             baseline / ssf / inline 3 reps, ssf-k5 1 rep
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
P0=$HERE/../phase0
USR=${SUDO_USER:-$USER}
DATA=${1:-$(eval echo ~"$USR")/ssf-data}
ROOT=${ROOT:-$HERE/runs/campaign-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$ROOT"; LOG=$ROOT/CAMPAIGN.log
say() { echo "$(date -u +%FT%TZ) $*" | tee -a "$LOG"; }
export RSS1=1 IDS_THREADS=1 IDS_TPACKET=v2 HOLD_US=2000

run1() { # phase tag mode prefix [VAR=value ...]
  local ph=$1 tag=$2 mode=$3 pre=$4; shift 4
  mkdir -p "$ROOT/$ph"
  # CPUs on the NIC's NUMA node (even numbers on these servers): one IDS worker on CPU 2, inline on four
  case "$mode" in ssf) set -- CPU_IDS=2 "$@";; inline) set -- CPU_IDS=2,4,8,10 "$@";; esac
  say "start $ph $tag ($mode $(basename "$pre") $*)"
  if env OUTROOT="$ROOT/$ph" "$@" "$HERE/run_twohost.sh" "$mode" "$pre" > "$ROOT/$ph/$tag.log" 2>&1; then
    say "done  $ph $tag: $(grep '^results:' "$ROOT/$ph/$tag.log" | awk '{print $2}' | xargs -r basename)"
  else
    say "FAIL  $ph $tag (see $ph/$tag.log)"; tail -n 5 "$ROOT/$ph/$tag.log" >> "$LOG"
  fi
  # compress the run's captures once summary.json exists (a full campaign is about 145 GB uncompressed)
  local d; for d in "$ROOT/$ph"/2*/; do
    [ -f "$d/summary.json" ] || continue
    for f in "$d"*.pcap; do [ -f "$f" ] && nice zstd -q -T8 -3 --rm "$f"; done
  done
  sleep 3
}

build() { # name src [make_traffic args]
  local name=$1 src=$2; shift 2
  [ -f "$DATA/${name}.pcap" ] && { say "traffic $name exists"; return 0; }
  for _ in $(seq 1 720); do [ -s "$DATA/$(basename "$src").done" ] && break; sleep 10; done   # wait for download
  [ -s "$DATA/$(basename "$src").done" ] || { say "download of $(basename "$src") not finished; skipping $name"; return 1; }
  say "build $name"
  sudo -u "$USR" python3 "$P0/make_traffic.py" "$DATA/$(basename "$src")" --duration 60 --episodes 50 \
    --beacon-us 100 --out "$DATA/$name" "$@" >> "$LOG" 2>&1 || { say "build $name failed"; return 1; }
}

compare() { python3 "$HERE/analyze_twohost.py" --compare "$ROOT/$1"/*-* > "$ROOT/$1/COMPARE.md" 2>&1 || true; }

say "campaign start, data $DATA, root $ROOT"
"$HERE/clock.sh" status >> "$LOG" 2>&1 || true

NQ=$DATA/nasdaq60wm
[ -f "$NQ.pcap" ] || build nasdaq60wm ny4-xnas-tvitch-a-20230822T133000.pcap.zst --offset 0
for r in 1 2 3; do
  run1 nasdaq r$r-baseline baseline "$NQ"
  run1 nasdaq r$r-ssf ssf "$NQ"
  run1 nasdaq r$r-ssf-k5 ssf "$NQ" RULES=ssf-phase0-k5.rules
  run1 nasdaq r$r-inline inline "$NQ"
done
for r in 1 2 3; do
  run1 nasdaq_x2 r$r-baseline baseline "$NQ" SPEED=2
  run1 nasdaq_x2 r$r-ssf ssf "$NQ" SPEED=2
done
for r in 1 2; do run1 linktap r$r-baseline-tap baseline "$NQ" TAP_B0=1; done
compare nasdaq; compare nasdaq_x2; compare linktap

declare -A SRC=([cme60wm]=dc3-glbx-ab-dedup-20230717T133000.pcap.zst [nyse60wm]=ny4-xnys-pillar-a-20230822T133000.pcap.zst
                [iex60wm]=20230822_IEXTP1_DEEP1.0.pcap.gz [eurex60wm]=fr2-xeur-eobi-a-20250414T140000.pcap.zst)
declare -A ARGS=([cme60wm]="--offset 0" [nyse60wm]="--offset 0" [iex60wm]="--start-ns 1692711000000000000 --offset 0"
                 [eurex60wm]="--offset 0")
for v in cme60wm nyse60wm iex60wm eurex60wm; do
  # shellcheck disable=SC2086
  build "$v" "${SRC[$v]}" ${ARGS[$v]} || continue
  cat "$DATA/${v}_meta.json" >> "$LOG"
  for r in 1 2 3; do
    run1 "$v" r$r-baseline baseline "$DATA/$v"
    run1 "$v" r$r-ssf ssf "$DATA/$v"
    run1 "$v" r$r-inline inline "$DATA/$v"
  done
  run1 "$v" r1-ssf-k5 ssf "$DATA/$v" RULES=ssf-phase0-k5.rules
  compare "$v"
done
chown -R "$USR": "$ROOT"
say "CAMPAIGN_DONE"
