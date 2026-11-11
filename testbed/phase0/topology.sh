#!/usr/bin/env bash
# SSF Phase 0 single-host topology built from Linux network namespaces and veth pairs.
#
#   ssf-rep  [rep0] ---- [dut_in]  ssf-dut  [dut_out] ---- [cons0]  ssf-cons
#                                     |
#                                  [dut_mir]
#                                     |
#                                  [ids0]  ssf-ids   (off-path Suricata, SSF modes)
#
# Usage: sudo ./topology.sh up MODE      MODE = baseline | ssf | inline
#        sudo ./topology.sh down
#   baseline : DUT forwards with a tc redirect only (no inspection) -> forwarding floor
#   ssf      : DUT forwards with tc redirect AND mirrors every frame to dut_mir (speculative path)
#   inline   : no tc forwarding; Suricata in AF_PACKET IPS mode bridges dut_in <-> dut_out
set -euo pipefail
NS=(ssf-rep ssf-dut ssf-cons ssf-ids)

down() {
  for n in "${NS[@]}"; do ip netns del "$n" 2>/dev/null || true; done
}

link() { # nsA ifA nsB ifB
  ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
}

up() {
  local mode=$1
  down
  for n in "${NS[@]}"; do
    ip netns add "$n"
    ip -n "$n" link set lo up
    ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  done
  link ssf-rep rep0 ssf-dut dut_in
  link ssf-dut dut_out ssf-cons cons0
  link ssf-dut dut_mir ssf-ids ids0
  for p in ssf-rep:rep0 ssf-dut:dut_in ssf-dut:dut_out ssf-dut:dut_mir ssf-cons:cons0 ssf-ids:ids0; do
    n=${p%%:*}; i=${p##*:}
    ip -n "$n" link set "$i" mtu 1600 up
    ip -n "$n" link set "$i" promisc on
    ip netns exec "$n" ethtool -K "$i" gro off gso off tso off rx off tx off >/dev/null 2>&1 || true
  done
  case "$mode" in
    baseline)
      ip netns exec ssf-dut tc qdisc add dev dut_in clsact
      ip netns exec ssf-dut tc filter add dev dut_in ingress prio 100 matchall \
        action mirred egress redirect dev dut_out ;;
    ssf)
      ip netns exec ssf-dut tc qdisc add dev dut_in clsact
      # Containment rules from controller.py use prio 10, so they run before this forwarding rule.
      ip netns exec ssf-dut tc filter add dev dut_in ingress prio 100 matchall \
        action mirred egress mirror dev dut_mir pipe \
        action mirred egress redirect dev dut_out ;;
    inline) : ;;
    *) echo "unknown mode $mode" >&2; exit 2 ;;
  esac
  echo "topology up (mode=$mode)"
}

case "${1:-}" in
  up) up "${2:?mode}" ;;
  down) down; echo "topology down" ;;
  *) echo "usage: $0 up baseline|ssf|inline | down" >&2; exit 2 ;;
esac
