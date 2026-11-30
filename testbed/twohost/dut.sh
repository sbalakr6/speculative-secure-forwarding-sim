#!/usr/bin/env bash
# Device under test (DUT) setup on server-2. run_twohost.sh calls this over SSH; it can also be run by hand.
#
#   sudo ./dut.sh up MODE RUNDIR      MODE = baseline | inline | ssf | calib
#   sudo ./dut.sh down RUNDIR         stop, save counters and logs into RUNDIR
#
#   B0 (eno1np0, from server-1 A0) --tc ingress redirect--> B1 (eno2np1, to server-1 A1)
#            |  tc mirror (ssf)
#            v
#        dut_mir --veth--> ids0 in netns ssf-ids: Suricata (off-path IDS) --EVE--> controller.py
#                                                     controller: tc flower drop on B0 + UDP invalidation to the gate
#   inline: no tc; Suricata AF_PACKET IPS bridges B0 <-> B1 in the root namespace.
#
# Environment: B0 [eno1np0] B1 [eno2np1] GATE [192.0.2.5:9999] IDS_THREADS [4]
#              CPU_IDS [2-5] CPU_CTL [6] IDS_TPACKET [v3] BLOCK_TIMEOUT_MS [1]
#              RULES [ssf-phase0.rules]  ssf-phase0-k5.rules = detection needs 5 frames per source
#              TAP_B0 [0]  1 = in-situ link calibration: lock the B0 hardware clock to B1 (phc2sys) and
#                          record hardware RX stamps of the probes on B0 (probe_b0.csv). AF_PACKET taps see
#                          a frame before tc ingress, so B0_rx - A0_tx is the inbound link alone.
#              CPU_TAP [7]
#              RSS1 [0]  1 = steer every flow on B0 to RX queue 0 (ethtool -X equal 1) so frames of all
#                        flows reach the mirror and the IDS in arrival order. The inspection watermark needs
#                        this: with several RX queues a beacon can overtake an earlier frame of another flow.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
P0=$HERE/../phase0
B0=${B0:-eno1np0}; B1=${B1:-eno2np1}; GATE=${GATE:-192.0.2.5:9999}
IDS_THREADS=${IDS_THREADS:-4}; CPU_IDS=${CPU_IDS:-2-5}; CPU_CTL=${CPU_CTL:-6}
IDS_TPACKET=${IDS_TPACKET:-v3}; BLOCK_TIMEOUT_MS=${BLOCK_TIMEOUT_MS:-1}
RULES=${RULES:-ssf-phase0.rules}; TAP_B0=${TAP_B0:-0}; CPU_TAP=${CPU_TAP:-7}; RSS1=${RSS1:-0}
SOCK=/run/ssf-twohost

# RSS1: move the RX queue 0 interrupt of each port to a CPU of its own (IRQ_CPU), so the single queue does
# not share CPU 0 with housekeeping work. The previous affinity is restored afterwards.
IRQ_CPU=${IRQ_CPU:-16}
pin_q0() { # dev...
  for d in "$@"; do
    local irq; irq=$(awk -F: -v n="i40e-$d-TxRx-0" '$0 ~ n"$" {gsub(/ /, "", $1); print $1}' /proc/interrupts)
    [ -n "$irq" ] || continue
    cat /proc/irq/$irq/smp_affinity_list > "/run/ssf-irq-$d" 2>/dev/null
    echo "$IRQ_CPU" > /proc/irq/$irq/smp_affinity_list 2>/dev/null || true
  done
  # one CPU now carries every packet: a larger softirq budget, and real-time priority for that CPU's
  # ksoftirqd, so work deferred after a budget squeeze is not delayed by milliseconds
  [ -f /run/ssf-irq-sysctl ] || sysctl -n net.core.netdev_budget net.core.netdev_budget_usecs | paste -sd' ' > /run/ssf-irq-sysctl
  sysctl -qw net.core.netdev_budget=1000 net.core.netdev_budget_usecs=8000
  local k; k=$(pgrep -x "ksoftirqd/$IRQ_CPU"); [ -n "$k" ] && chrt -f -p 50 "$k" 2>/dev/null || true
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
    local k; k=$(pgrep -x "ksoftirqd/$IRQ_CPU"); [ -n "$k" ] && chrt -o -p 0 "$k" 2>/dev/null || true
  fi
}

clear_dut() {
  for f in "$SOCK"/*.pid; do [ -f "$f" ] && kill -INT "$(cat "$f")" 2>/dev/null || true; done
  sleep 2
  for f in "$SOCK"/*.pid; do [ -f "$f" ] && kill -TERM "$(cat "$f")" 2>/dev/null || true; rm -f "$f"; done
  tc qdisc del dev "$B0" clsact 2>/dev/null || true
  tc qdisc del dev "$B1" clsact 2>/dev/null || true
  ip netns del ssf-ids 2>/dev/null || true
  ip link del dut_mir 2>/dev/null || true
  # undo per-run NIC state: B0 hardware RX stamping (TAP_B0) slows every PTP-format probe through B0,
  # the single-queue RSS table (RSS1) and the static neighbour entry for the gate
  python3 "$HERE/probe.py" hwts --iface "$B0" --off > /dev/null 2>&1 || true
  ethtool -X "$B0" default > /dev/null 2>&1 || true
  unpin_q0 "$B0" "$B1"
  ip neigh del "${GATE%%:*}" dev "$B1" 2>/dev/null || true
}

capture_block() {
  if [ "$IDS_TPACKET" = v3 ]; then
    printf '    tpacket-v3: yes\n    block-size: 1048576\n    block-timeout: %s\n    ring-size: 65536' "$BLOCK_TIMEOUT_MS"
  else
    printf '    tpacket-v3: no\n    ring-size: 65536'
  fi
}

mkconf() { # run rulefile evetype eve afpacket-block
  sed -e "s#@LOGDIR@#$1#; s#@RULEDIR@#$P0/suricata#; s#@RULEFILE@#$2#; s#@EVETYPE@#$3#; s#@EVE@#$4#" \
      "$P0/suricata/suricata-phase0.yaml" | awk -v blk="$5" '{ if ($0=="@AFPACKET@") print blk; else print }' > "$1/suricata.yaml"
}

start_bg() { # name cmd...   (detached so it survives the SSH session)
  local n=$1; shift
  setsid nohup "$@" > "$RUN/$n.out" 2>&1 < /dev/null &
  echo $! > "$SOCK/$n.pid"
}

wait_suricata() {
  for _ in $(seq 1 120); do grep -qi "engine started" "$RUN/suricata.out" "$RUN/suricata.log" 2>/dev/null && return 0; sleep 0.5; done
  echo "Suricata did not start; see $RUN/suricata.out" >&2; exit 1
}

# kernel state for attributing stalls: per-CPU softirq backlog/squeeze counters, i40e queue interrupts,
# and a timestamp so the kernel log for the run window can be saved at the end.
kstate() {
  cat /proc/net/softnet_stat > "$1/softnet_stat_$2.txt" 2>&1 || true
  cat /proc/interrupts > "$1/interrupts_$2.txt" 2>&1 || true
  cat /proc/softirqs > "$1/softirqs_$2.txt" 2>&1 || true
  if [ "$2" = before ]; then date +%s > "$1/.t_up"; fi
  return 0
}

up() {
  MODE=$1; RUN=$2
  mkdir -p "$RUN" "$SOCK"
  clear_dut
  { uname -a; lscpu | grep -E 'Model name|^CPU\(s\)|NUMA node'; free -m | head -2; suricata -V 2>/dev/null | head -1;
    ethtool -i "$B0" | head -3; cat /sys/class/net/"$B0"/device/numa_node; } > "$RUN/dut_machine.txt" 2>&1
  ip link set "$B0" promisc on; ip link set "$B1" promisc on
  ethtool -S "$B0" > "$RUN/ethtool_B0_before.txt" 2>&1 || true
  ethtool -S "$B1" > "$RUN/ethtool_B1_before.txt" 2>&1 || true
  kstate "$RUN" before
  ping -c 1 -W 1 -I "$B1" "${GATE%%:*}" > /dev/null 2>&1 || true   # resolve ARP before the run
  # pin the gate's MAC: while a neighbour entry is being re-resolved the kernel queues only a few packets,
  # and at 10,000 watermarks/s an invalidation can be dropped in that window
  mac=$(ip neigh show "${GATE%%:*}" dev "$B1" | awk '/lladdr/ {print $3; exit}')
  [ -n "$mac" ] && ip neigh replace "${GATE%%:*}" lladdr "$mac" dev "$B1" nud permanent
  if [ "$RSS1" = 1 ]; then ethtool -X "$B0" equal 1; pin_q0 "$B0" "$B1"; fi
  ethtool -x "$B0" | head -4 > "$RUN/rss_B0.txt" 2>&1 || true
  case "$MODE" in
    calib) echo "calib: server-2 is not on the path (A0 cabled directly to A1)";;
    baseline)
      tc qdisc add dev "$B0" clsact
      tc filter add dev "$B0" ingress prio 100 matchall action mirred egress redirect dev "$B1" ;;
    ssf)
      ip netns add ssf-ids
      ip link add dut_mir type veth peer name ids0 netns ssf-ids
      ip link set dut_mir mtu 9000 up
      ip -n ssf-ids link set lo up
      ip -n ssf-ids link set ids0 mtu 9000 up promisc on
      ethtool -K dut_mir gro off gso off tso off >/dev/null 2>&1 || true
      ip netns exec ssf-ids ethtool -K ids0 gro off gso off tso off >/dev/null 2>&1 || true
      ip netns exec ssf-ids sysctl -qw net.ipv6.conf.all.disable_ipv6=1
      tc qdisc add dev "$B0" clsact
      # controller.py adds flower drop rules at prio 10, ahead of this forwarding rule.
      tc filter add dev "$B0" ingress prio 100 matchall \
        action mirred egress mirror dev dut_mir pipe action mirred egress redirect dev "$B1"
      start_bg controller taskset -c "$CPU_CTL" python3 "$P0/controller.py" --eve-sock "$SOCK/eve.sock" \
        --gate-udp "$GATE" --dev "$B0" --log "$RUN/controller.jsonl"
      until [ -S "$SOCK/eve.sock" ]; do sleep 0.1; done
      mkconf "$RUN" "$RULES" unix_dgram "$SOCK/eve.sock" "  - interface: ids0
    threads: $IDS_THREADS
    cluster-id: 99
    cluster-type: cluster_flow
    use-mmap: yes
$(capture_block)"
      start_bg suricata ip netns exec ssf-ids taskset -c "$CPU_IDS" suricata -c "$RUN/suricata.yaml" --af-packet \
        --runmode workers -l "$RUN" -k none
      wait_suricata ;;
    inline)
      mkconf "$RUN" ssf-phase0-inline.rules regular eve.json "  - interface: $B0
    threads: $IDS_THREADS
    cluster-id: 98
    cluster-type: cluster_flow
    copy-mode: ips
    copy-iface: $B1
    use-mmap: yes
    tpacket-v3: no
    ring-size: 65536
  - interface: $B1
    threads: $IDS_THREADS
    cluster-id: 97
    cluster-type: cluster_flow
    copy-mode: ips
    copy-iface: $B0
    use-mmap: yes
    tpacket-v3: no"
      start_bg suricata taskset -c "$CPU_IDS" suricata -c "$RUN/suricata.yaml" --af-packet --runmode workers \
        -l "$RUN" -k none
      wait_suricata ;;
    *) echo "MODE must be baseline, inline, ssf or calib" >&2; exit 2 ;;
  esac
  if [ "$TAP_B0" = 1 ] && [ "$MODE" != calib ]; then
    start_bg phc2sys_B0 phc2sys -s "$B1" -c "$B0" -O 0 -R 16 -m
    start_bg probe_b0 taskset -c "$CPU_TAP" python3 "$HERE/probe.py" rx --iface "$B0" --out "$RUN/probe_b0.csv" \
      --ready "$RUN/.b0_ready"
    for _ in $(seq 1 50); do [ -f "$RUN/.b0_ready" ] && break; sleep 0.1; done
    sleep 3   # let phc2sys settle B0 onto B1 before the probes start
    tail -n 3 "$RUN/phc2sys_B0.out" || true
  fi
  echo "dut up (mode=$MODE)"
}

down() {
  RUN=$1
  tc -s filter show dev "$B0" ingress > "$RUN/tc_B0_ingress.txt" 2>&1 || true
  ethtool -S "$B0" > "$RUN/ethtool_B0_after.txt" 2>&1 || true
  ethtool -S "$B1" > "$RUN/ethtool_B1_after.txt" 2>&1 || true
  kstate "$RUN" after
  journalctl -k --since "@$(cat "$RUN/.t_up" 2>/dev/null || echo 0)" --no-pager -o short-iso-precise > "$RUN/kernel_log.txt" 2>&1 || true
  clear_dut
  ip link set "$B0" promisc off; ip link set "$B1" promisc off
  [ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER": "$RUN"
  echo "dut down"
}

case "${1:-}" in
  up) up "${2:?mode}" "${3:?rundir}" ;;
  down) down "${2:?rundir}" ;;
  *) echo "usage: sudo $0 up MODE RUNDIR | down RUNDIR" >&2; exit 2 ;;
esac
