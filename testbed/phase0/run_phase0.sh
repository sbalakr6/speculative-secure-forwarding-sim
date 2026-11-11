#!/usr/bin/env bash
# Run one SSF Phase 0 experiment on a single Linux host (for example a GMKtec NucBox K2).
#
#   sudo ./run_phase0.sh MODE TRAFFIC_PREFIX
#     MODE            baseline | inline | ssf | ssf-nogate
#     TRAFFIC_PREFIX  output prefix of make_traffic.py (uses PREFIX.pcap and PREFIX_truth.csv)
#
# Environment overrides (defaults in brackets):
#   SPEED [1]         tcpreplay --multiplier (1 = real exchange timing)
#   HOLD_US [2000]    commit-gate hold in microseconds (ssf mode); ssf-nogate forces 0
#   EVERY [1000]      one benign order per EVERY market-data frames
#   IDS_THREADS [2]   Suricata worker threads
#   IDS_TPACKET [v3]  off-path capture: v3 = block mode, no drops but adds up to BLOCK_TIMEOUT_MS of detection
#                     delay; v2 = per-packet mode, lowest delay but drops packets if Suricata falls behind
#   BLOCK_TIMEOUT_MS [1]  tpacket-v3 block timeout
#   CPU_REPLAY [2] CPU_GATE [3] CPU_DUMP [4,5] CPU_IDS [6-9] CPU_CTL [10]   taskset CPU lists
#   OUTROOT [runs]    results directory
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
MODE=${1:?mode}; PREFIX=$(realpath "${2:?traffic prefix}")
SPEED=${SPEED:-1}; HOLD_US=${HOLD_US:-2000}; EVERY=${EVERY:-1000}; IDS_THREADS=${IDS_THREADS:-2}
CPU_REPLAY=${CPU_REPLAY:-2}; CPU_GATE=${CPU_GATE:-3}; CPU_DUMP=${CPU_DUMP:-4,5}; CPU_IDS=${CPU_IDS:-6-9}; CPU_CTL=${CPU_CTL:-10}
OUTROOT=${OUTROOT:-$HERE/runs}
IDS_TPACKET=${IDS_TPACKET:-v3}; BLOCK_TIMEOUT_MS=${BLOCK_TIMEOUT_MS:-1}
if [ "$IDS_TPACKET" = v3 ]; then
  IDS_CAPTURE="    tpacket-v3: yes
    block-size: 1048576
    block-timeout: $BLOCK_TIMEOUT_MS
    ring-size: 65536"
else
  IDS_CAPTURE="    tpacket-v3: no
    ring-size: 65536"
fi
RUN=$OUTROOT/$(date -u +%Y%m%dT%H%M%SZ)-$MODE
SOCK=/run/ssf-phase0
mkdir -p "$RUN" "$SOCK"
TOPO=$MODE
case "$MODE" in
  ssf) ;;
  ssf-nogate) HOLD_US=0; TOPO=ssf ;;
  inline|baseline) HOLD_US=0 ;;
  *) echo "MODE must be baseline, inline, ssf or ssf-nogate" >&2; exit 2 ;;
esac

pids=()
cleanup() {
  for p in "${pids[@]}"; do kill -INT "$p" 2>/dev/null || true; done
  sleep 2
  for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  "$HERE/topology.sh" down >/dev/null
}
trap cleanup EXIT

echo "== machine" | tee "$RUN/run.log"
{ uname -a; lscpu | grep -E 'Model name|^CPU\(s\)|Thread|MHz'; free -m | head -2;
  suricata -V 2>/dev/null | head -1; tcpreplay -V 2>&1 | head -1; python3 -V; } > "$RUN/machine.txt" 2>&1
cat > "$RUN/config.json" <<J
{"mode":"$MODE","traffic":"$(basename "$PREFIX")","speed":$SPEED,"hold_us":$HOLD_US,"every":$EVERY,"ids_threads":$IDS_THREADS,"ids_tpacket":"$IDS_TPACKET","block_timeout_ms":$BLOCK_TIMEOUT_MS}
J
cp "${PREFIX}_truth.csv" "$RUN/truth.csv"; cp "${PREFIX}_meta.json" "$RUN/traffic_meta.json" 2>/dev/null || true

"$HERE/topology.sh" up "$TOPO" | tee -a "$RUN/run.log"

# Suricata configuration
mkconf() { # rulefile evetype eve afpacket-block
  sed -e "s#@LOGDIR@#$RUN#; s#@RULEDIR@#$HERE/suricata#; s#@RULEFILE@#$1#; s#@EVETYPE@#$2#; s#@EVE@#$3#" \
      "$HERE/suricata/suricata-phase0.yaml" | awk -v blk="$4" '{ if ($0=="@AFPACKET@") print blk; else print }' > "$RUN/suricata.yaml"
}
start_suricata() { # namespace
  ip netns exec "$1" taskset -c "$CPU_IDS" suricata -c "$RUN/suricata.yaml" --af-packet --runmode workers \
     -l "$RUN" -k none > "$RUN/suricata.out" 2>&1 &
  pids+=($!)
  for _ in $(seq 1 120); do grep -qi "engine started" "$RUN/suricata.out" "$RUN/suricata.log" 2>/dev/null && return 0; sleep 0.5; done
  echo "Suricata did not start; see $RUN/suricata.out" >&2; exit 1
}

case "$MODE" in
  ssf|ssf-nogate)
    ip netns exec ssf-dut taskset -c "$CPU_CTL" python3 "$HERE/controller.py" --eve-sock $SOCK/eve.sock \
       --gate-sock $SOCK/gate.sock --dev dut_in --log "$RUN/controller.jsonl" &
    pids+=($!)
    until [ -S $SOCK/eve.sock ]; do sleep 0.1; done
    mkconf ssf-phase0.rules unix_dgram $SOCK/eve.sock "  - interface: ids0
    threads: $IDS_THREADS
    cluster-id: 99
    cluster-type: cluster_flow
    use-mmap: yes
$IDS_CAPTURE"
    start_suricata ssf-ids ;;
  inline)
    mkconf ssf-phase0-inline.rules regular eve.json "  - interface: dut_in
    threads: $IDS_THREADS
    cluster-id: 98
    cluster-type: cluster_flow
    copy-mode: ips
    copy-iface: dut_out
    use-mmap: yes
    tpacket-v3: no
    ring-size: 65536
  - interface: dut_out
    threads: 1
    cluster-id: 97
    cluster-type: cluster_flow
    copy-mode: ips
    copy-iface: dut_in
    use-mmap: yes
    tpacket-v3: no"
    start_suricata ssf-dut ;;
esac

ip netns exec ssf-cons taskset -c "$CPU_GATE" python3 "$HERE/gate.py" --iface cons0 --sock $SOCK/gate.sock \
   --hold-us "$HOLD_US" --every "$EVERY" --log "$RUN/gate.json" &
pids+=($!)
ip netns exec ssf-rep taskset -c "$CPU_DUMP" tcpdump -Z root -i rep0 -Q out -j host --time-stamp-precision=nano -B 262144 \
   -s 0 -w "$RUN/rep.pcap" > "$RUN/tcpdump_rep.txt" 2>&1 &
pids+=($!)
ip netns exec ssf-cons taskset -c "$CPU_DUMP" tcpdump -Z root -i cons0 -Q in -j host --time-stamp-precision=nano -B 262144 \
   -s 0 -w "$RUN/cons.pcap" > "$RUN/tcpdump_cons.txt" 2>&1 &
pids+=($!)
sleep 3

echo "== replay ${PREFIX}.pcap at x$SPEED ($MODE)" | tee -a "$RUN/run.log"
ip netns exec ssf-rep taskset -c "$CPU_REPLAY" tcpreplay -i rep0 --preload-pcap --multiplier="$SPEED" \
   "${PREFIX}.pcap" 2>&1 | tee "$RUN/tcpreplay.txt"
sleep 3
cleanup; trap - EXIT
python3 "$HERE/analyze.py" "$RUN" | tee -a "$RUN/run.log"
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER": "$OUTROOT"
echo "results: $RUN"
