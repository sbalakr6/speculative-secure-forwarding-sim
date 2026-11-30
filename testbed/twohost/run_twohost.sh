#!/usr/bin/env bash
# Run one SSF experiment on the two-server testbed. Run on server-1 with sudo; server-2 is driven over SSH.
#
#   sudo ./run_twohost.sh MODE TRAFFIC_PREFIX
#     MODE            baseline | inline | ssf | ssf-nogate | calib
#     TRAFFIC_PREFIX  output prefix of ../phase0/make_traffic.py (PREFIX.pcap, PREFIX_truth.csv)
#
#   server-1 A0 eno1np0 ==10G DAC==> server-2 B0 eno1np0 --DUT--> B1 eno2np1 ==10G DAC==> server-1 A1 eno2np1
#   server-1: tcpreplay + probe sender + tcpdump (send side) on A0; gate + probe receiver + tcpdump on A1
#   server-2: tc forwarding, Suricata, containment controller (dut.sh)
#   calib:    A0 cabled straight to A1 (server-2 not on the path): measures wire + NIC + capture floor
#
# Two timing sources are recorded for every run:
#   1. hardware: PTP-format probes (probe.py), stamped by the X710 on A0 TX and A1 RX. The two port clocks
#      are locked to server-1's system clock by phc2sys (clock.sh). This is NIC-to-NIC one-way latency.
#   2. software: kernel timestamps of every replayed frame from tcpdump on A0 (out) and A1 (in), the same
#      clock on one host. Includes server-1 kernel transmit/receive time on top of the path.
# Controller times on server-2 are converted through the PTP-locked clocks (clock.sh start).
#
# Environment (defaults in brackets):
#   DUT [labuser@192.0.2.37]   REMOTE_REPO [~/speculative-secure-forwarding-sim on server-2]
#   A0 [eno1np0] A1 [eno2np1] B0 [eno1np0] B1 [eno2np1]  GATE_ADDR [192.0.2.5] GATE_PORT [9999]
#   SPEED [1] HOLD_US [2000] EVERY [1000] PROBE_US [1000] IDS_THREADS [4] IDS_TPACKET [v3]
#   RULES [ssf-phase0.rules] TAP_B0 [0] RSS1 [0] (see dut.sh; RSS1 also steers A1 to one RX queue so the
#   gate sees beacons and data in wire order)
#   CPU_* : by default picked from the CPUs local to the NIC's NUMA node
#   OUTROOT [testbed/twohost/runs]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
P0=$HERE/../phase0
MODE=${1:?mode}; PREFIX=$(realpath "${2:?traffic prefix}")
DUT=${DUT:-labuser@192.0.2.37}; REMOTE_REPO=${REMOTE_REPO:-speculative-secure-forwarding-sim}
A0=${A0:-eno1np0}; A1=${A1:-eno2np1}; B0=${B0:-eno1np0}; B1=${B1:-eno2np1}
GATE_ADDR=${GATE_ADDR:-192.0.2.5}; GATE_PORT=${GATE_PORT:-9999}
SPEED=${SPEED:-1}; HOLD_US=${HOLD_US:-2000}; EVERY=${EVERY:-1000}; PROBE_US=${PROBE_US:-1000}
IDS_THREADS=${IDS_THREADS:-4}; IDS_TPACKET=${IDS_TPACKET:-v3}; BLOCK_TIMEOUT_MS=${BLOCK_TIMEOUT_MS:-1}
RULES=${RULES:-ssf-phase0.rules}; TAP_B0=${TAP_B0:-0}; RSS1=${RSS1:-0}
OUTROOT=${OUTROOT:-$HERE/runs}
USR=${SUDO_USER:-$USER}
CLK=/run/ssf-clock

# RSS1: move the RX queue 0 interrupt of each port to a CPU of its own (IRQ_CPU), so the single queue does
# not share CPU 0 with housekeeping work. The previous affinity is restored afterwards.
IRQ_CPU=${IRQ_CPU:-16}
# A1's single receive queue gets a CPU of its own (IRQ_CPU_A1), apart from A0's transmit completions:
# with both on one CPU, NYSE bursts (about 0.5 Mpps over 1 ms) overflowed A1's 8160-slot RX ring
# (rx_missed_errors on server-1; server-2 saw no drops).
IRQ_CPU_A1=${IRQ_CPU_A1:-18}
pin_q0() { # dev... (CPU from PIN_CPU, default IRQ_CPU)
  local cpu=${PIN_CPU:-$IRQ_CPU}
  for d in "$@"; do
    local irq; irq=$(awk -F: -v n="i40e-$d-TxRx-0" '$0 ~ n"$" {gsub(/ /, "", $1); print $1}' /proc/interrupts)
    [ -n "$irq" ] || continue
    cat /proc/irq/$irq/smp_affinity_list > "/run/ssf-irq-$d" 2>/dev/null
    echo "$cpu" > /proc/irq/$irq/smp_affinity_list 2>/dev/null || true
  done
  # one CPU now carries every packet: a larger softirq budget, and real-time priority for that CPU's
  # ksoftirqd, so work deferred after a budget squeeze is not delayed by milliseconds
  [ -f /run/ssf-irq-sysctl ] || sysctl -n net.core.netdev_budget net.core.netdev_budget_usecs | paste -sd' ' > /run/ssf-irq-sysctl
  sysctl -qw net.core.netdev_budget=1000 net.core.netdev_budget_usecs=8000
  local k; k=$(pgrep -x "ksoftirqd/$cpu"); [ -n "$k" ] && chrt -f -p 50 "$k" 2>/dev/null || true
}
unpin_q0() {
  for d in "$@"; do
    [ -f "/run/ssf-irq-$d" ] || continue
    local irq; irq=$(awk -F: -v n="i40e-$d-TxRx-0" '$0 ~ n"$" {gsub(/ /, "", $1); print $1}' /proc/interrupts)
    [ -n "$irq" ] && cat "/run/ssf-irq-$d" > /proc/irq/$irq/smp_affinity_list 2>/dev/null || true
    rm -f "/run/ssf-irq-$d"
  done
  if [ -f /run/ssf-irq-sysctl ]; then
    read -r b u < /run/ssf-irq-sysctl
    sysctl -qw net.core.netdev_budget="$b" net.core.netdev_budget_usecs="$u"; rm -f /run/ssf-irq-sysctl
    local c k; for c in $IRQ_CPU $IRQ_CPU_A1; do
      k=$(pgrep -x "ksoftirqd/$c"); [ -n "$k" ] && chrt -o -p 0 "$k" 2>/dev/null || true
    done
  fi
}
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }

DUT_MODE=$MODE
case "$MODE" in
  ssf) ;;
  ssf-nogate) HOLD_US=0; DUT_MODE=ssf ;;
  baseline|inline|calib) HOLD_US=0 ;;
  *) echo "MODE must be baseline, inline, ssf, ssf-nogate or calib" >&2; exit 2 ;;
esac

# CPUs on the NIC's NUMA node: skip the first two, then replay, probe tx, probe rx, gate, 2x tcpdump.
mapfile -t LC < <(python3 - "$A0" <<'PY'
import sys
s = open(f"/sys/class/net/{sys.argv[1]}/device/local_cpulist").read().strip()
cpus = []
for part in s.split(","):
    a, _, b = part.partition("-")
    cpus += list(range(int(a), int(b or a) + 1))
for c in cpus[2:9]:
    print(c)
PY
)
CPU_REPLAY=${CPU_REPLAY:-${LC[0]}}; CPU_PTX=${CPU_PTX:-${LC[1]}}; CPU_PRX=${CPU_PRX:-${LC[2]}}
CPU_GATE=${CPU_GATE:-${LC[3]}}; CPU_DUMP=${CPU_DUMP:-${LC[4]},${LC[5]}}

ID=$(date -u +%Y%m%dT%H%M%SZ)-$MODE
RUN=$OUTROOT/$ID; RDIR=/tmp/ssf-twohost/$ID
rsh() { sudo -u "$USR" ssh -o BatchMode=yes -o ConnectTimeout=5 "$DUT" "$@"; }

if [ "$MODE" != calib ]; then
  rsh "sudo -n true" || { echo "server-2: SSH key login and passwordless sudo are required (README step 2)" >&2; exit 1; }
  [ -f $CLK/ptp4l_gm.pid ] && kill -0 "$(cat $CLK/ptp4l_gm.pid)" 2>/dev/null \
    || { echo "testbed clock is not running: sudo ./clock.sh start" >&2; exit 1; }
  c=$(rsh "cat /sys/class/net/$B0/carrier /sys/class/net/$B1/carrier" 2>/dev/null | tr -d '\n')
  [ "$c" = 11 ] || { echo "server-2 $B0/$B1 carrier=$c; both must be cabled to server-1" >&2; exit 1; }
else
  [ -f $CLK/phc2sys_A0.pid ] || { echo "run: sudo ./clock.sh local" >&2; exit 1; }
  # the calibration path must be one cable A0 -> A1 with server-2 off the path
  # an administratively down port has no readable carrier; count it as no link
  c=$(rsh "for i in $B0 $B1; do cat /sys/class/net/\$i/carrier 2>/dev/null || echo 0; done" 2>/dev/null | tr -d '\n' || true)
  case "$c" in
    00) echo "calib: server-2 $B0 and $B1 have no link (off the path)" ;;
    "") echo "calib: could not reach server-2 to check its links; continuing" ;;
    *)  echo "calib: server-2 $B0/$B1 carrier=$c, so server-2 is still cabled. Connect $A0 directly to $A1 first." >&2; exit 1 ;;
  esac
  rsh "sudo -n tc filter show dev $B0 ingress" 2>/dev/null | grep -q . && echo "warning: server-2 still has a tc rule on $B0" >&2
fi
mkdir -p "$RUN"   # only after the pre-run checks pass, so a refused run leaves no empty folder
declare -A L0
for f in $CLK/phc2sys_A0.log $CLK/phc2sys_A1.log $CLK/ptp4l_gm.log; do L0[$f]=$(wc -l < "$f" 2>/dev/null || echo 0); done
if [ "$MODE" != calib ]; then
  R0=$(rsh "sudo -n wc -l < $CLK/ptp4l_slave.log; sudo -n wc -l < $CLK/phc2sys_B1.log" | tr '\n' ' ')
fi

pids=()
dut_up=0
cleanup() {
  for p in "${pids[@]}"; do kill -INT "$p" 2>/dev/null || true; done
  sleep 2
  for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  ip link set "$A1" promisc off 2>/dev/null || true
  if [ "$RSS1" = 1 ]; then ethtool -X "$A1" default 2>/dev/null || true; unpin_q0 "$A0" "$A1"; fi
  if [ $dut_up = 1 ]; then
    rsh "cd $REMOTE_REPO && sudo -n env B0=$B0 B1=$B1 ./testbed/twohost/dut.sh down $RDIR" 2>&1 | tee -a "$RUN/run.log" || true
    mkdir -p "$RUN/dut"
    # tar over ssh: copies dot files and files owned by root, which scp with a glob did not
    if rsh "sudo -n tar -C $RDIR -cf - ." | tar -C "$RUN/dut" -xf - 2>> "$RUN/run.log"; then
      echo "copied server-2 files: $(ls "$RUN/dut" | wc -l)" | tee -a "$RUN/run.log"
    else
      echo "could not copy server-2 files from $RDIR" | tee -a "$RUN/run.log"
    fi
    dut_up=0
  fi
}
trap cleanup EXIT

{ uname -a; lscpu | grep -E 'Model name|^CPU\(s\)|NUMA node'; free -m | head -2; tcpreplay -V 2>&1 | head -1;
  python3 -V; ethtool -i "$A0" | head -3; echo "cpus: replay=$CPU_REPLAY ptx=$CPU_PTX prx=$CPU_PRX gate=$CPU_GATE dump=$CPU_DUMP"; } \
  > "$RUN/machine.txt" 2>&1
cat > "$RUN/config.json" <<J
{"testbed":"two-server","mode":"$MODE","traffic":"$(basename "$PREFIX")","speed":$SPEED,"hold_us":$HOLD_US,"every":$EVERY,
 "probe_us":$PROBE_US,"ids_threads":$IDS_THREADS,"ids_tpacket":"$IDS_TPACKET","block_timeout_ms":$BLOCK_TIMEOUT_MS,
 "rules":"$RULES","irq_cpu":"${IRQ_CPU}","irq_cpu_a1":"${IRQ_CPU_A1}","cpu_ids":"${CPU_IDS:-default}","tap_b0":$TAP_B0,"rss1":$RSS1,
 "a0":"$A0","a1":"$A1","b0":"$B0","b1":"$B1"}
J
"$HERE/tune.sh" show $A0 $A1 > "$RUN/tune_server1.txt" 2>&1 || true
[ "$MODE" != calib ] && { rsh "cd $REMOTE_REPO && sudo -n ./testbed/twohost/tune.sh show $B0 $B1" > "$RUN/tune_server2.txt" 2>&1 || true; }
cp "${PREFIX}_truth.csv" "$RUN/truth.csv"; cp "${PREFIX}_meta.json" "$RUN/traffic_meta.json" 2>/dev/null || true

if [ "$MODE" != calib ]; then
  echo "== server-2: dut.sh up $DUT_MODE" | tee "$RUN/run.log"
  dut_up=1
  rsh "cd $REMOTE_REPO && sudo -n env B0=$B0 B1=$B1 GATE=$GATE_ADDR:$GATE_PORT IDS_THREADS=$IDS_THREADS \
       IDS_TPACKET=$IDS_TPACKET ${CPU_IDS:+CPU_IDS=$CPU_IDS} BLOCK_TIMEOUT_MS=$BLOCK_TIMEOUT_MS RULES=$RULES TAP_B0=$TAP_B0 RSS1=$RSS1 ./testbed/twohost/dut.sh up $DUT_MODE $RDIR" | tee -a "$RUN/run.log"
fi

ip link set "$A1" promisc on
if [ "$RSS1" = 1 ]; then ethtool -X "$A1" equal 1; pin_q0 "$A0"; PIN_CPU=$IRQ_CPU_A1 pin_q0 "$A1"; fi
ethtool -S "$A0" > "$RUN/ethtool_A0_before.txt" 2>&1 || true
ethtool -S "$A1" > "$RUN/ethtool_A1_before.txt" 2>&1 || true
cat /proc/net/softnet_stat > "$RUN/softnet_stat_before.txt"; cat /proc/interrupts > "$RUN/interrupts_before.txt"
FILTER="not udp port 319 and not udp port $GATE_PORT and not ether proto 0x88f7 and not arp"

taskset -c "$CPU_GATE" python3 "$P0/gate.py" --iface "$A1" --inv-udp "$GATE_ADDR:$GATE_PORT" \
  --skip-udp-ports "319,$GATE_PORT" --hold-us "$HOLD_US" --every "$EVERY" --log "$RUN/gate.json" --events "$RUN/gate_events.json" &
pids+=($!)
taskset -c "$CPU_DUMP" tcpdump -Z root -i "$A0" -Q out -j host --time-stamp-precision=nano -B 524288 -s 0 \
  -w "$RUN/rep.pcap" "$FILTER" > "$RUN/tcpdump_rep.txt" 2>&1 &
pids+=($!)
taskset -c "$CPU_DUMP" tcpdump -Z root -i "$A1" -Q in -j host --time-stamp-precision=nano -B 524288 -s 0 \
  -w "$RUN/cons.pcap" "$FILTER" > "$RUN/tcpdump_cons.txt" 2>&1 &
pids+=($!)
rm -f "$RUN/.rx_ready"
taskset -c "$CPU_PRX" python3 "$HERE/probe.py" rx --iface "$A1" --out "$RUN/probe_rx.csv" --ready "$RUN/.rx_ready" \
  2> "$RUN/probe_rx.txt" &
pids+=($!)
for _ in $(seq 1 50); do [ -f "$RUN/.rx_ready" ] && break; sleep 0.1; done
taskset -c "$CPU_PTX" python3 "$HERE/probe.py" tx --iface "$A0" --interval-us "$PROBE_US" --out "$RUN/probe_tx.csv" \
  2> "$RUN/probe_tx.txt" &
pids+=($!)
sleep 3

echo "== replay ${PREFIX}.pcap at x$SPEED on $A0 ($MODE)" | tee -a "$RUN/run.log"
date +%s%N > "$RUN/replay_cmd_ns.txt"
taskset -c "$CPU_REPLAY" tcpreplay -i "$A0" --preload-pcap --multiplier="$SPEED" "${PREFIX}.pcap" 2>&1 | tee "$RUN/tcpreplay.txt"
sleep 3
ethtool -S "$A0" > "$RUN/ethtool_A0_after.txt" 2>&1 || true
ethtool -S "$A1" > "$RUN/ethtool_A1_after.txt" 2>&1 || true
cat /proc/net/softnet_stat > "$RUN/softnet_stat_after.txt"; cat /proc/interrupts > "$RUN/interrupts_after.txt"
cleanup; trap - EXIT

# clock servo lines written during this run
mkdir -p "$RUN/clock"
for f in $CLK/phc2sys_A0.log $CLK/phc2sys_A1.log $CLK/ptp4l_gm.log; do
  [ -f "$f" ] && tail -n +"$(( ${L0[$f]} + 1 ))" "$f" > "$RUN/clock/$(basename "$f")"
done
if [ "$MODE" != calib ]; then
  read -r s0 p0 <<< "$R0"
  rsh "sudo -n tail -n +$((s0 + 1)) $CLK/ptp4l_slave.log" > "$RUN/clock/ptp4l_slave.log" || true
  rsh "sudo -n tail -n +$((p0 + 1)) $CLK/phc2sys_B1.log" > "$RUN/clock/phc2sys_B1.log" || true
  [ -f "$RUN/dut/controller.jsonl" ] && cp "$RUN/dut/controller.jsonl" "$RUN/controller.jsonl"
fi

python3 "$HERE/analyze_twohost.py" "$RUN" | tee -a "$RUN/run.log"
chown -R "$USR": "$OUTROOT"
echo "results: $RUN"
