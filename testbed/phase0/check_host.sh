#!/usr/bin/env bash
# Report whether this Ubuntu host can run the SSF Phase 0 testbed. Read-only apart from loading
# kernel modules. Run: sudo ./check_host.sh | tee host_$(hostname).txt
set -u
ok(){ printf '  [OK]   %s\n' "$*"; }; bad(){ printf '  [FAIL] %s\n' "$*"; }; info(){ printf '  %s\n' "$*"; }
echo "== Host"; info "$(hostname) | $(. /etc/os-release; echo "$PRETTY_NAME") | kernel $(uname -r)"
grep -qi microsoft /proc/version && bad "WSL detected: use native Ubuntu" || ok "not WSL"
v=$(systemd-detect-virt 2>/dev/null); v=${v:-unknown}; [ "$v" = none ] && ok "bare metal" || info "virtualization: $v (timings will include hypervisor noise)"
echo "== CPU / memory"
info "$(lscpu | sed -n 's/^Model name:\s*//p') | $(nproc) logical CPUs | $(free -g | awk '/Mem:/{print $2" GB RAM"}')"
g=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a); info "CPU governor: $g"
echo "== Network interfaces"
for i in $(ls /sys/class/net | grep -v '^lo$'); do
  sp=$(cat /sys/class/net/$i/speed 2>/dev/null || echo ?); st=$(cat /sys/class/net/$i/operstate)
  drv=$(ethtool -i "$i" 2>/dev/null | awk '/^driver:/{print $2}')
  ts=$(ethtool -T "$i" 2>/dev/null)
  if echo "$ts" | grep -qE '^\s*all\s*$'; then hw="all-packets"
  elif echo "$ts" | grep -q 'hardware-receive'; then hw="ptp-only"
  else hw=no; fi
  ip4=$(ip -4 -o addr show "$i" | awk '{print $4}' | head -1)
  info "$i  state=$st  speed=${sp}Mb/s  driver=${drv:-?}  hw-rx-timestamps=$hw  ${ip4}"
done
echo "== Kernel features for Phase 0"
for m in veth cls_flower act_mirred sch_ingress; do modprobe "$m" 2>/dev/null || true; done   # may be built in
ip netns add ssf-check 2>/dev/null && { ok "network namespaces"; ip netns del ssf-check; } || bad "network namespaces"
if ip link add ssfchk0 type veth peer name ssfchk1 2>/dev/null; then
  ok "veth pairs"; ip link set ssfchk0 up; ip link set ssfchk1 up
  tc qdisc add dev ssfchk0 clsact 2>/dev/null && ok "tc clsact qdisc" || bad "tc clsact qdisc"
  tc filter add dev ssfchk0 ingress prio 10 protocol ip flower src_ip 10.66.0.1 action drop 2>/dev/null \
    && ok "tc flower + drop" || bad "tc flower (cls_flower) not available"
  tc filter add dev ssfchk0 ingress prio 20 matchall action mirred egress mirror dev ssfchk1 2>/dev/null \
    && ok "tc mirred mirror" || bad "tc mirred (act_mirred) not available"
  ip link del ssfchk0
else bad "veth pairs (Unknown device type?)"; fi
echo "== Tools"
for t in suricata tcpreplay tcpdump tc python3 jq git; do
  case $t in suricata|tc) f=-V;; *) f=--version;; esac
  command -v "$t" >/dev/null && ok "$t: $($t $f 2>&1 | head -1 | cut -c1-60)" || bad "$t not installed (run sudo ./install.sh)"
done
python3 -c 'import zstandard' 2>/dev/null && ok "python3 zstandard" || bad "python3-zstandard missing"
echo "== Clock"
timedatectl 2>/dev/null | grep -E 'synchronized|NTP service' | sed 's/^ */  /'
command -v ptp4l >/dev/null && ok "linuxptp installed" || info "linuxptp not installed (only needed for two-host latency, Phase 1)"
echo "== Disk"; df -h --output=avail,target / | tail -1 | awk '{print "  free on /: "$1}'
