#!/usr/bin/env bash
# Clock setup for the two-server SSF testbed (run on server-1 with sudo; drives server-2 over SSH).
#
#   sudo ./clock.sh start     start PTP + phc2sys on both servers, wait until locked
#   sudo ./clock.sh status    print the latest offsets
#   sudo ./clock.sh diag      show PTP state, processes and whether PTP frames reach server-2
#   sudo ./clock.sh stop      stop everything and re-enable NTP on server-2
#   sudo ./clock.sh local     only lock the two server-1 PHCs to its system clock (calibration cabling,
#                             where A0 is cabled straight to A1 and server-2 is not connected)
#
# Clock chain (server-1 is the reference; it keeps NTP):
#   server-1 CLOCK_REALTIME --phc2sys--> PHC of A0 (eno1np0)       probe TX hardware stamps
#   server-1 CLOCK_REALTIME --phc2sys--> PHC of A1 (eno2np1)       probe RX hardware stamps, PTP master
#   A1 PHC --ptp4l (L2, hardware stamps, 16 Sync/s) over the A1-B1 cable--> B1 PHC on server-2
#   server-2 B1 PHC --phc2sys--> server-2 CLOCK_REALTIME            controller / Suricata timestamps
# NTP is switched off on server-2 while the testbed clock runs, because phc2sys now steers that clock.
#
# Environment: DUT [labuser@192.0.2.37]  A0 [eno1np0] A1 [eno2np1] B1 [eno2np1]  LOCK_NS [1000]
set -uo pipefail
DUT=${DUT:-labuser@192.0.2.37}
A0=${A0:-eno1np0}; A1=${A1:-eno2np1}; B1=${B1:-eno2np1}
LOCK_NS=${LOCK_NS:-1000}; SETTLE_NS=${SETTLE_NS:-100}; SETTLE_N=${SETTLE_N:-10}
D=/run/ssf-clock
# Ubuntu confines ptp4l with AppArmor: it may only read config files under /etc/linuxptp/.
CFG=/etc/linuxptp
USR=${SUDO_USER:-$USER}
rsh() { sudo -u "$USR" ssh -o BatchMode=yes -o ConnectTimeout=5 "$DUT" "$@"; }

# The X710 receive-timestamp filter only recognizes PTP version 2.0. linuxptp 4.x sends 2.1 by default,
# which the NIC ignores ("received SYNC without timestamp"), so force minor version 0.
gm_cfg() { cat <<C
[global]
ptp_minor_version 0
priority1 1
priority2 1
network_transport L2
time_stamping hardware
tx_timestamp_timeout 50
logSyncInterval -4
logMinDelayReqInterval -4
logAnnounceInterval 0
C
}
slave_cfg() { cat <<C
[global]
ptp_minor_version 0
slaveOnly 1
network_transport L2
time_stamping hardware
tx_timestamp_timeout 50
logMinDelayReqInterval -4
C
}

last_offset() { # log file -> latest absolute clock offset in ns, or "none"
  # phc2sys and per-message ptp4l lines: "... offset -12 s2 freq ..."
  # ptp4l at more than 1 Sync/s prints a 1 s summary instead: "rms 7 max 15 freq ..." (max is used)
  awk '/ offset /{ for (i=1;i<=NF;i++) if ($i=="offset") v=$(i+1) }
       /: rms /{ for (i=1;i<=NF;i++) if ($i=="max") v=$(i+1) }
       END { if (v=="") print "none"; else { v+=0; print (v<0?-v:v) } }' "$1"
}

port_state() { # ptp4l log, interface -> last state of that port (MASTER, SLAVE, UNCALIBRATED, LISTENING, FAULTY)
  awk -v p="($2):" 'index($0, p) && / to [A-Z_]+ on /{ for (i=1;i<=NF;i++) if ($i=="to") st=$(i+1) } END { print (st==""?"none":st) }' "$1"
}

start() {
  command -v ptp4l >/dev/null && command -v phc2sys >/dev/null || { echo "install linuxptp on server-1: sudo apt install linuxptp"; exit 1; }
  rsh 'command -v ptp4l >/dev/null && command -v phc2sys >/dev/null && sudo -n true' \
    || { echo "server-2: need SSH key login, passwordless sudo and linuxptp (see README)"; exit 1; }
  stop >/dev/null 2>&1
  pkill -x ptp4l 2>/dev/null; pkill -x phc2sys 2>/dev/null
  rsh "sudo -n pkill -x ptp4l; sudo -n pkill -x phc2sys" 2>/dev/null
  mkdir -p $D
  mkdir -p $CFG; gm_cfg > $CFG/ssf-gm.conf
  setsid nohup phc2sys -s CLOCK_REALTIME -c "$A0" -O 0 -R 16 -m > $D/phc2sys_A0.log 2>&1 < /dev/null & echo $! > $D/phc2sys_A0.pid
  setsid nohup phc2sys -s CLOCK_REALTIME -c "$A1" -O 0 -R 16 -m > $D/phc2sys_A1.log 2>&1 < /dev/null & echo $! > $D/phc2sys_A1.pid
  setsid nohup ptp4l -f $CFG/ssf-gm.conf -i "$A1" -m > $D/ptp4l_gm.log 2>&1 < /dev/null & echo $! > $D/ptp4l_gm.pid
  rsh "sudo -n bash -s" <<R
set -e
mkdir -p $D
mkdir -p $CFG
cat > $CFG/ssf-slave.conf <<'C'
$(slave_cfg)
C
timedatectl set-ntp false
pkill -x ptp4l || true; pkill -x phc2sys || true
setsid nohup ptp4l -f $CFG/ssf-slave.conf -i $B1 -m > $D/ptp4l_slave.log 2>&1 < /dev/null & echo \$! > $D/ptp4l_slave.pid
rm -f $D/phc2sys_B1.log
R
  sleep 1
  if ! kill -0 "$(cat $D/ptp4l_gm.pid)" 2>/dev/null; then
    echo "server-1 ptp4l exited:"; head -n 5 $D/ptp4l_gm.log; exit 1; fi
  if ! rsh "sudo -n kill -0 \$(sudo -n cat $D/ptp4l_slave.pid)" 2>/dev/null; then
    echo "server-2 ptp4l exited:"; rsh "sudo -n head -n 5 $D/ptp4l_slave.log"; exit 1; fi
  echo "waiting for lock (|offset| < $LOCK_NS ns on every servo, then $SETTLE_N checks in a row < $SETTLE_NS ns; up to 240 s)"
  good=0
  for _ in $(seq 1 120); do
    sleep 2
    rsh "sudo -n cat $D/ptp4l_slave.log" > $D/ptp4l_slave.remote.log 2>/dev/null
    # Start server-2's system-clock servo only after its NIC clock has locked to server-1. If it starts
    # earlier, ptp4l later steps the NIC clock and phc2sys can only slew the system clock towards it.
    # -S 0.0001 lets phc2sys step the system clock whenever it is more than 100 us off.
    if [ "$(port_state $D/ptp4l_slave.remote.log "$B1")" = SLAVE ] && [ "$(last_offset $D/ptp4l_slave.remote.log)" != none ] \
       && [ "$(last_offset $D/ptp4l_slave.remote.log)" -lt "$LOCK_NS" ] && ! rsh "test -f $D/phc2sys_B1.pid"; then
      rsh "sudo -n bash -c 'setsid nohup phc2sys -s $B1 -c CLOCK_REALTIME -O 0 -R 16 -S 0.0001 -m > $D/phc2sys_B1.log 2>&1 < /dev/null & echo \$! > $D/phc2sys_B1.pid'"
      echo "  server-2 NIC clock locked; starting server-2 system clock servo"
    fi
    rsh "sudo -n cat $D/phc2sys_B1.log" > $D/phc2sys_B1.remote.log 2>/dev/null || : > $D/phc2sys_B1.remote.log
    ok=1; settled=1; line=""
    sst=$(port_state $D/ptp4l_slave.remote.log "$B1"); gst=$(port_state $D/ptp4l_gm.log "$A1")
    line=" server-1=$gst server-2=$sst"
    [ "$sst" = SLAVE ] || ok=0
    for f in $D/phc2sys_A0.log $D/phc2sys_A1.log $D/ptp4l_slave.remote.log $D/phc2sys_B1.remote.log; do
      v=$(last_offset "$f"); line="$line $(basename "$f" .log)=$v"
      [ "$v" = none ] && { ok=0; continue; }
      [ "$v" -lt "$LOCK_NS" ] || ok=0
      [ "$v" -lt "$SETTLE_NS" ] || settled=0
    done
    # After a cold boot the servos lock below 1 us quickly but take a minute or two to settle; runs started
    # in that window showed clock p99 of about 0.5-1 us instead of about 15 ns.
    if [ $ok = 1 ] && [ $settled = 1 ]; then good=$((good + 1)); else good=0; fi
    echo " $line  settled=$good/$SETTLE_N"
    [ $good -ge "$SETTLE_N" ] && { echo "clock locked"; exit 0; }
  done
  echo "clock did not settle within 240 s"; diag; exit 1
}

local_only() {
  stop >/dev/null 2>&1
  mkdir -p $D
  setsid nohup phc2sys -s CLOCK_REALTIME -c "$A0" -O 0 -R 16 -m > $D/phc2sys_A0.log 2>&1 < /dev/null & echo $! > $D/phc2sys_A0.pid
  setsid nohup phc2sys -s CLOCK_REALTIME -c "$A1" -O 0 -R 16 -m > $D/phc2sys_A1.log 2>&1 < /dev/null & echo $! > $D/phc2sys_A1.pid
  sleep 10
  echo "A0 offset $(last_offset $D/phc2sys_A0.log) ns, A1 offset $(last_offset $D/phc2sys_A1.log) ns"
}

diag() {
  echo "== server-1 ptp4l (master on $A1)"; tail -n 6 $D/ptp4l_gm.log 2>/dev/null
  echo "== server-2 ptp4l (slave on $B1)"; rsh "sudo -n tail -n 6 $D/ptp4l_slave.log" 2>/dev/null
  echo "== processes"; pgrep -a ptp4l; pgrep -a phc2sys; rsh "pgrep -a ptp4l; pgrep -a phc2sys" | sed 's/^/server-2: /'
  echo "== PTP frames arriving on server-2 $B1 (5 s)"
  rsh "sudo -n timeout 5 tcpdump -i $B1 -c 5 -nn -e ether proto 0x88f7 2>&1 | tail -n 7"
  echo "== other time services on server-2"
  rsh "systemctl is-active chrony chronyd systemd-timesyncd ptp4l phc2sys 2>/dev/null | paste -sd' '"
}

status() {
  for f in $D/phc2sys_A0.log $D/phc2sys_A1.log $D/ptp4l_gm.log; do echo "== server-1 $(basename "$f")"; tail -n 2 "$f" 2>/dev/null; done
  for f in ptp4l_slave phc2sys_B1; do echo "== server-2 $f"; rsh "sudo -n tail -n 2 $D/$f.log" 2>/dev/null; done
}

stop() {
  for p in $D/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; rm -f "$p"; done
  rsh "sudo -n bash -c 'for p in $D/*.pid; do [ -f \$p ] && kill \$(cat \$p) 2>/dev/null; rm -f \$p; done; timedatectl set-ntp true'"
  echo "clock stopped; NTP re-enabled on server-2"
}

case "${1:-}" in
  start) start ;; local) local_only ;; status) status ;; diag) diag ;; stop) stop ;;
  *) echo "usage: sudo $0 start|local|status|diag|stop"; exit 2 ;;
esac
