"""SSF Phase 0 containment controller (runs inside the DUT namespace).

Receives Suricata EVE alerts on a unix datagram socket. On the first alert for a source IP it
  1. installs a tc flower drop rule on the DUT ingress (revocation), and
  2. sends an invalidation message to the commit gate (compensation trigger).
Inspection watermark: an alert for a beacon (sid 9000002, payload "SSF-WM" + 10 digits, see
make_traffic.py) is forwarded to the gate as {"wm": n} and not treated as an attack. Alerts arrive in
the IDS's processing order, so an invalidation is always sent before any later watermark. The tc rule
install (fork + exec, about 1.5 ms) runs in a worker thread so it does not delay later watermarks.
Every action is logged with CLOCK_REALTIME nanosecond timestamps to controller.jsonl.

  python3 controller.py --eve-sock /run/ssf-phase0/eve.sock --gate-sock /run/ssf-phase0/gate.sock \\
      --dev dut_in --log runs/X/controller.jsonl [--dry-run]
  Two-server testbed: --dev eno1np0 --gate-udp 192.0.2.5:9999 (invalidation sent over the DUT egress link)
"""
import argparse
import datetime as dt
import json
import os
import signal
import socket
import queue
import re
import subprocess
import threading
import time

BEACON_SID = 9000002
WM_RE = re.compile(r"SSF-WM(\d{10})")


def eve_ts_ns(s):
    # e.g. 2023-08-22T13:30:00.131384+0000
    d = dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z")
    return int(d.timestamp()) * 1_000_000_000 + d.microsecond * 1000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eve-sock", required=True)
    ap.add_argument("--gate-sock", default="")
    ap.add_argument("--gate-udp", default="", help="HOST:PORT of a gate on another machine (two-server testbed)")
    ap.add_argument("--dev", default="dut_in")
    ap.add_argument("--prio", type=int, default=10)
    ap.add_argument("--log", required=True)
    ap.add_argument("--dry-run", action="store_true", help="do not call tc (for testing without a testbed)")
    a = ap.parse_args()

    if os.path.exists(a.eve_sock):
        os.unlink(a.eve_sock)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    s.bind(a.eve_sock)
    os.chmod(a.eve_sock, 0o666)
    g = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) if a.gate_sock else None
    gu = None
    if a.gate_udp:
        h, _, port = a.gate_udp.rpartition(":")
        gu = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM), (h, int(port)))

    blocked = set()
    n_alerts = 0
    n_wm = 0
    wm_lag = []   # (beacon n, t_read - eve packet ts) for every 100th beacon
    jobs = queue.Queue()

    def send_gate(payload):
        if g is not None:
            try:
                g.sendto(payload, a.gate_sock)
            except OSError:
                pass
        if gu is not None:
            try:
                gu[0].sendto(payload, gu[1])
            except OSError:
                pass

    def enforcer():
        while True:
            item = jobs.get()
            if item is None:
                return
            src, ev, t_read, t_notify = item
            rc = 0
            if not a.dry_run:
                rc = subprocess.run(["tc", "filter", "add", "dev", a.dev, "ingress", "prio", str(a.prio), "protocol",
                                     "ip", "flower", "src_ip", src, "action", "drop"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
            t_enf = time.time_ns()
            log.write(json.dumps({"src_ip": src, "eve_pkt_ts_ns": eve_ts_ns(ev["timestamp"]), "t_read_ns": t_read,
                                  "t_notified_ns": t_notify, "t_enforced_ns": t_enf, "tc_rc": rc,
                                  "sid": ev.get("alert", {}).get("signature_id")}) + "\n")
    log = open(a.log, "a", buffering=1)
    stop = {"v": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(v=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(v=True))
    worker = threading.Thread(target=enforcer, daemon=True)
    worker.start()
    s.settimeout(0.2)
    while not stop["v"]:
        try:
            msg = s.recv(65536)
        except socket.timeout:
            continue
        t_read = time.time_ns()
        try:
            ev = json.loads(msg)
        except ValueError:
            continue
        if ev.get("event_type") != "alert":
            continue
        if ev.get("alert", {}).get("signature_id") == BEACON_SID:
            m = WM_RE.search(ev.get("payload_printable", ""))
            if m:
                n = int(m.group(1))
                send_gate(json.dumps({"wm": n}).encode())
                n_wm += 1
                if n % 100 == 0:
                    wm_lag.append((n, t_read - eve_ts_ns(ev["timestamp"])))
            continue
        n_alerts += 1
        src = ev.get("src_ip")
        if not src or src in blocked:
            continue
        blocked.add(src)
        # Invalidate at the gate first: the gate only needs to learn the source before its hold expires,
        # and the tc rule install (fork + exec of tc, about 1.5 ms) would otherwise sit in front of it.
        t_notify = time.time_ns()
        send_gate(json.dumps({"src_ip": src, "t_ns": t_notify}).encode())
        jobs.put((src, ev, t_read, t_notify))
    jobs.put(None)
    worker.join()
    log.write(json.dumps({"summary": True, "alerts": n_alerts, "sources_blocked": len(blocked),
                          "watermarks_forwarded": n_wm, "wm_lag_ns_sample": wm_lag}) + "\n")
    log.close()
    os.unlink(a.eve_sock)


if __name__ == "__main__":
    main()
