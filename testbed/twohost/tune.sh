#!/usr/bin/env bash
# Low-latency host settings for the two-server testbed. Run on BOTH servers, as root.
# Settings are applied at runtime and are undone by a reboot (or by "tune.sh restore").
#
#   sudo ./tune.sh cpu  [ports]   C1E/C6 off (POLL and C1 only), "performance" frequency governor
#   sudo ./tune.sh nic  [ports]   cpu + irqbalance stopped + interrupt moderation off on the test ports
#   sudo ./tune.sh show [ports]   print the current settings (run_twohost.sh saves this into each run)
#   sudo ./tune.sh restore [ports] undo: states enabled, schedutil, adaptive moderation, irqbalance started
#
# Each level is meant to be measured as its own step (untuned -> cpu -> nic) so the paper can state the
# effect of each change. Default ports: eno1np0 eno2np1.
set -u
CMD=${1:-show}; shift || true
PORTS=${*:-eno1np0 eno2np1}

deep_states() {  # cpuidle states with exit latency above 2 us (C1E, C6 on Cascade Lake)
  for d in /sys/devices/system/cpu/cpu*/cpuidle/state*; do
    [ "$(cat "$d/latency")" -gt 2 ] && echo "$d"
  done
}

cpu() {
  for d in $(deep_states); do echo 1 > "$d/disable"; done
  for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > "$g"; done
}

nic() {
  cpu
  systemctl stop irqbalance 2>/dev/null || true
  for p in $PORTS; do
    ethtool -C "$p" adaptive-rx off adaptive-tx off rx-usecs 0 tx-usecs 0 2>&1 | grep -v "not modified" || true
  done
}

restore() {
  for d in $(deep_states); do echo 0 > "$d/disable"; done
  for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo schedutil > "$g" 2>/dev/null || true; done
  for p in $PORTS; do ethtool -C "$p" adaptive-rx on adaptive-tx on 2>/dev/null || true; done
  systemctl start irqbalance 2>/dev/null || true
}

show() {
  echo "host: $(hostname)  kernel: $(uname -r)"
  echo "cpus: $(nproc)  threads_per_core: $(lscpu | awk -F: '/Thread\(s\) per core/{gsub(/ /,"",$2);print $2}')"
  echo "governor: $(sort -u /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | tr '\n' ' ')"
  echo "intel_pstate: $(cat /sys/devices/system/cpu/intel_pstate/status 2>/dev/null)  no_turbo: $(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null)"
  echo -n "idle states enabled on cpu0:"
  for d in /sys/devices/system/cpu/cpu0/cpuidle/state*; do [ "$(cat "$d/disable")" = 0 ] && echo -n " $(cat "$d/name")"; done; echo
  echo "MHz: $(awk '/cpu MHz/{printf "%.0f ", $4}' /proc/cpuinfo)"
  echo "irqbalance: $(systemctl is-active irqbalance 2>/dev/null)"
  echo "thp: $(cat /sys/kernel/mm/transparent_hugepage/enabled)"
  for p in $PORTS; do
    echo "$p: mtu $(cat /sys/class/net/$p/mtu) $(ethtool -c "$p" 2>/dev/null | awk '/^Adaptive/{print "adaptive_rx="$3" adaptive_tx="$5} /^rx-usecs:/{print "rx-usecs="$2} /^tx-usecs:/{print "tx-usecs="$2}' | tr '\n' ' ')"
  done
}

case "$CMD" in
  cpu) cpu; show;;
  nic) nic; show;;
  restore) restore; show;;
  show) show;;
  *) echo "usage: $0 cpu|nic|show|restore [ports]" >&2; exit 2;;
esac
