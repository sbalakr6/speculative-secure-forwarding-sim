#!/usr/bin/env bash
# Install Phase 0 dependencies on Ubuntu 24.04 LTS or later (run once, with sudo).
set -euo pipefail
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y suricata tcpreplay tcpdump iproute2 ethtool \
  python3 python3-zstandard jq
systemctl disable --now suricata 2>/dev/null || true   # we start Suricata ourselves
# Performance-oriented host settings (revert with a reboot):
for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > "$g" 2>/dev/null || true; done
sysctl -qw net.core.rmem_max=268435456 net.core.wmem_max=268435456 net.core.netdev_max_backlog=250000
echo "Phase 0 dependencies installed."
suricata -V | head -1; tcpreplay -V 2>&1 | head -1
