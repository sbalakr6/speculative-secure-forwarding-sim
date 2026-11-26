#!/usr/bin/env bash
# Prepare the direct test links for the two-server SSF testbed and report what the NICs support.
# Run on BOTH servers:  sudo ./prep_links.sh eno1np0 eno2np1 | tee links_$(hostname).txt
# Settings are not persistent (they reset at reboot); rerun before each session.
set -u
[ $# -ge 1 ] || { echo "usage: sudo $0 IFACE [IFACE ...]"; exit 1; }
MTU=${MTU:-9000}
for i in "$@"; do
  echo "=== $i"
  ethtool -i "$i" | grep -E '^(driver|version|firmware-version|bus-info):' | sed 's/^/  /'
  echo "  speed: $(cat /sys/class/net/$i/speed 2>/dev/null)Mb/s  link: $(cat /sys/class/net/$i/operstate)"
  ip link set "$i" mtu "$MTU" && echo "  mtu set to $MTU"          # replayed frames are up to ~1526 bytes
  # Per-packet timing: no packet merging or splitting on the test path.
  for f in gro lro gso tso rx-gro-hw rx-gro-list; do ethtool -K "$i" "$f" off 2>/dev/null; done
  echo "  offloads: $(ethtool -k "$i" | grep -E '^(generic-receive-offload|large-receive-offload|rx-gro-hw):' | tr -s ' ' | tr '\n' ' ')"
  ethtool -A "$i" rx off tx off 2>/dev/null && echo "  pause frames: off"
  mx=$(ethtool -g "$i" 2>/dev/null | awk '/Pre-set maximums/{f=1} f&&/^RX:/{print $2; exit}')
  [ -n "$mx" ] && ethtool -G "$i" rx "$mx" 2>/dev/null && echo "  rx ring: $mx"
  sysctl -qw "net.ipv6.conf.$i.disable_ipv6=1" "net.ipv4.conf.$i.rp_filter=0"
  echo "  ipv6: off (no router/neighbor chatter on the test link)"
  echo "  timestamping:"
  ethtool -T "$i" | sed -n '/Capabilities/,$p' | sed 's/^/    /'
done
echo "=== PTP hardware clocks (same index on both ports = one shared clock, no phc2sys needed)"
for i in "$@"; do echo "  $i -> PHC $(ethtool -T "$i" | awk -F': ' '/PTP Hardware Clock|Hardware timestamp provider index/{print $2; exit}')"; done
echo "=== Receive timestamp coverage"
for i in "$@"; do
  if ethtool -T "$i" | grep -qE '^\s*all\s*$'; then echo "  $i: every received packet (filter 'all')"
  else echo "  $i: PTP-format packets only (no 'all' filter); use PTP-format latency probes or a card with 'all'"; fi
done
echo "=== IP forwarding (must be 0 on both servers): $(sysctl -n net.ipv4.ip_forward)"
