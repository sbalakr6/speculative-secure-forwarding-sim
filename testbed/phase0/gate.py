"""SSF Phase 0 commit gate + mock order gateway (runs inside the consumer namespace).

Reads market data from the consumer interface with an AF_PACKET socket. Every K-th benign UDP frame,
and every attack frame (source 10.66.0.0/16, ground truth used only to label orders), "derives" an
order. Each order is held for --hold-us microseconds and then released (written to the log as sent
to the exchange), unless an invalidation for its source IP arrives first, in which case it is
blocked. With --hold-us 0 the gate is disabled (the "ssf-nogate" mode).

The live gate is time-based: the hold is the verification-lag bound Delta (Theorem 2) measured for
this inspection pipeline.

Watermark (release-when-cleared) evaluation. When the replay carries inspection beacons
(make_traffic.py --beacon-us) and the controller forwards the IDS alert for each beacon as {"wm": n},
the gate also records, on its own clock:
  * for every order: creation time, source, label, and the beacon it depends on (dep = last beacon
    seen on this interface + 1: the order may depend on any frame that arrived before beacon dep);
  * the arrival time of every watermark message and every invalidation;
  * the first time each source address was seen.
A watermark gate releases an order when a watermark >= dep has arrived and blocks it if its source was
invalidated by then. Because orders are not sent anywhere, the decisions of every policy (time holds,
watermark, watermark + new-flow settle) follow exactly from these recorded times; analyze_twohost.py
evaluates them all on the same run (--events FILE).

  python3 gate.py --iface cons0 --sock /run/ssf-phase0/gate.sock --hold-us 2000 --every 1000 --log X
"""
import argparse
import collections
import json
import os
import select
import signal
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcapio import udp_view  # noqa: E402
from make_traffic import parse_beacon  # noqa: E402

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_STATISTICS = 6
SO_RCVBUFFORCE = 33
PACKET_OUTGOING = 4


def udp_rcvbuf_errors():
    """Host-wide UDP RcvbufErrors counter (drops on full socket receive buffers)."""
    try:
        for line in open("/proc/net/snmp"):
            if line.startswith("Udp:") and "RcvbufErrors" not in line:
                return int(line.split()[5])
    except (OSError, IndexError, ValueError):
        pass
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="cons0")
    ap.add_argument("--sock", default="", help="unix datagram socket for invalidations (single host)")
    ap.add_argument("--inv-udp", default="", help="ADDR:PORT to receive invalidations over UDP (two-server testbed)")
    ap.add_argument("--skip-udp-ports", default="", help="comma list of UDP ports that are not market data")
    ap.add_argument("--hold-us", type=float, default=2000.0)
    ap.add_argument("--every", type=int, default=1000, help="one benign order per this many frames")
    ap.add_argument("--log", required=True)
    ap.add_argument("--events", default="", help="write order / watermark / invalidation times here (JSON)")
    a = ap.parse_args()

    p = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        p.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 26)
    except OSError:
        p.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    p.bind((a.iface, 0))
    p.setblocking(False)
    if a.inv_udp:
        h, _, port = a.inv_udp.rpartition(":")
        inv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            inv.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 25)
        except OSError:
            inv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
        inv.bind((h, int(port)))
    else:
        if not a.sock:
            ap.error("--sock or --inv-udp is required")
        if os.path.exists(a.sock):
            os.unlink(a.sock)
        inv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        inv.bind(a.sock)
        os.chmod(a.sock, 0o666)
    inv.setblocking(False)
    skip = {int(x) for x in a.skip_udp_ports.split(",") if x}

    rcvbuf0 = udp_rcvbuf_errors()
    hold = int(a.hold_us * 1000)
    held = collections.deque()  # (release_ns, created_ns, src, tainted)
    invalid = {}
    st = collections.Counter()
    tainted_log = []
    stop = {"v": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(v=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(v=True))
    n = 0
    last_beacon = 0
    beacon_seen = []      # (beacon n, arrival ns) on the data path
    wm_log = []           # (watermark n, arrival ns)
    inv_log = []          # (src, arrival ns)
    first_seen = {}       # src -> first arrival ns
    orders = []           # (created ns, src, tainted, dep)

    def release(now):
        while held and held[0][0] <= now:
            _r, c, src, t = held.popleft()
            if src in invalid and invalid[src] <= now:
                st["blocked_tainted" if t else "blocked_benign"] += 1
                if t:
                    tainted_log.append({"src_ip": src, "created_ns": c, "outcome": "blocked", "t_ns": now})
                continue
            st["released_tainted" if t else "released_benign"] += 1
            if t:
                tainted_log.append({"src_ip": src, "created_ns": c, "outcome": "released", "t_ns": now})

    while not stop["v"]:
        timeout = 0.05
        if held:
            timeout = max(0.0, (held[0][0] - time.time_ns()) / 1e9)
        r, _, _ = select.select([p, inv], [], [], timeout)
        now = time.time_ns()
        if inv in r:
            while True:
                try:
                    m = json.loads(inv.recv(4096))
                    if "wm" in m:
                        wm_log.append((int(m["wm"]), now))
                        st["watermarks"] += 1
                        continue
                    invalid.setdefault(m["src_ip"], now)
                    inv_log.append((m["src_ip"], now))
                    st["invalidations"] += 1
                except (BlockingIOError, ValueError):
                    break
        if p in r:
            for _ in range(4096):
                try:
                    fr, addr = p.recvfrom(65536)
                except BlockingIOError:
                    break
                if addr[2] == PACKET_OUTGOING:
                    continue
                v = udp_view(fr)
                if v is None or v[2] in skip or v[3] in skip:
                    continue
                b = parse_beacon(fr)
                if b is not None:
                    last_beacon = b
                    st["beacons"] += 1
                    if a.events:
                        beacon_seen.append((b, time.time_ns()))
                    continue
                n += 1
                src = socket.inet_ntoa(v[0])
                if a.events and src not in first_seen:
                    first_seen[src] = now
                tainted = src.startswith("10.66.")
                if tainted or n % a.every == 0:
                    st["orders_tainted" if tainted else "orders_benign"] += 1
                    held.append((now + hold, now, src, tainted))
                    if a.events:
                        orders.append((time.time_ns(), src, tainted, last_beacon + 1))
            st["frames"] = n
        release(time.time_ns())
    release(1 << 62)
    raw = p.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
    pk, drops = struct.unpack("II", raw)
    st["af_packet_drops"] = drops
    st["udp_rcvbuf_errors_host"] = udp_rcvbuf_errors() - rcvbuf0
    with open(a.log, "w") as f:
        json.dump({"hold_us": a.hold_us, "every": a.every, "counts": dict(st), "tainted_orders": tainted_log}, f)
    if a.events:
        with open(a.events, "w") as f:
            json.dump({"orders": orders, "watermarks": wm_log, "invalidations": inv_log,
                       "beacons_seen": beacon_seen, "first_seen": first_seen}, f)
    if not a.inv_udp:
        os.unlink(a.sock)


if __name__ == "__main__":
    main()
