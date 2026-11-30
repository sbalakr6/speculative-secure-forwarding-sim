"""Hardware-timestamped latency probes for NICs that only time-stamp PTP packets (Intel X710 / i40e).

The X710 cannot hardware-time-stamp arbitrary received packets; its receive filter only matches PTP
event messages. Each probe is therefore a valid PTPv2 Sync message over UDP (port 319) that carries a
probe sequence number. Probes share the forwarding path with the replayed market data, so their
one-way latency is the latency of the device under test (DUT) path at that moment.

  sudo python3 probe.py tx --iface eno1np0 --interval-us 1000 --out tx.csv        # on the sender port
  sudo python3 probe.py rx --iface eno2np1 --out rx.csv                           # on the receiver port
  sudo python3 probe.py hwts --iface eno1np0                                      # only enable HW stamping

tx: UDP socket bound to the port, SO_TIMESTAMPING with hardware and software TX stamps (OPT_ID gives
    the probe number). Runs until SIGINT/SIGTERM or --count probes.
rx: AF_PACKET socket with a kernel BPF filter (udp dst port 319) and hardware + software RX stamps.
Both write CSV rows: seq, hardware ns (PHC time), software ns (CLOCK_REALTIME), user-space ns.

Hardware TX and RX stamps come from the PTP hardware clocks (PHC) of the two ports. On the X710 each
port has its own PHC, so both PHCs must be disciplined to the same clock (clock.sh runs phc2sys for
this) before rx_hw - tx_hw is a valid one-way latency.
"""
import argparse
import csv
import ctypes
import fcntl
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time

# Linux constants (x86_64)
SO_TIMESTAMPING = 37
SCM_TIMESTAMPING = 37
SO_BINDTODEVICE = 25
SOF_TX_HARDWARE, SOF_TX_SOFTWARE, SOF_RX_HARDWARE, SOF_RX_SOFTWARE = 1, 2, 4, 8
SOF_SOFTWARE, SOF_RAW_HARDWARE, SOF_OPT_ID, SOF_OPT_TSONLY = 16, 64, 128, 2048
# Without OPT_TX_SWHW the kernel skips the software TX stamp when the NIC will hardware-stamp the packet.
SOF_OPT_TX_SWHW = 1 << 14
MSG_ERRQUEUE = 0x2000
IP_RECVERR = 11
SO_EE_ORIGIN_TIMESTAMPING = 4
SIOCSHWTSTAMP = 0x89B0
HWTSTAMP_TX_ON = 1
HWTSTAMP_FILTER_PTP_V2_EVENT = 12
SO_ATTACH_FILTER = 26
ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4

PTP_PORT = 319
PTP_GROUP = "224.0.1.129"
CLOCK_ID = b"SSFPROBE"  # PTP clockIdentity field, marks our probes


def build_probe(seq):
    """PTPv2 Sync message (44 bytes, PTP domain 99 so no PTP daemon adopts it). The 48-bit probe number goes in originTimestamp.seconds."""
    hdr = struct.pack(">BBHBBHq4s8sHHBb", 0x00, 0x02, 44, 99, 0, 0x0200, 0, b"\0" * 4, CLOCK_ID, 1,
                      seq & 0xFFFF, 0, 0)
    body = struct.pack(">HII", (seq >> 32) & 0xFFFF, seq & 0xFFFFFFFF, 0)
    return hdr + body


def parse_probe(frame):
    """Return the probe number if this Ethernet frame is one of our probes, else None."""
    off = 12
    et = struct.unpack(">H", frame[off:off + 2])[0]
    off += 2
    while et == 0x8100:
        et = struct.unpack(">H", frame[off + 2:off + 4])[0]
        off += 4
    if et != 0x0800 or len(frame) < off + 28 or frame[off + 9] != 17:
        return None
    u = off + (frame[off] & 0x0F) * 4
    if struct.unpack(">H", frame[u + 2:u + 4])[0] != PTP_PORT:
        return None
    p = frame[u + 8:]
    if len(p) < 44 or p[20:28] != CLOCK_ID:
        return None
    hi, lo = struct.unpack(">HI", p[34:40])
    return (hi << 32) | lo


def parse_scm_timestamping(data):
    """struct scm_timestamping: ts[0] software, ts[1] legacy, ts[2] raw hardware -> (sw_ns, hw_ns)."""
    v = struct.unpack("qqqqqq", data[:48])
    return v[0] * 1_000_000_000 + v[1], v[4] * 1_000_000_000 + v[5]


def enable_hwts(iface, off=False):
    """SIOCSHWTSTAMP: TX on, RX PTPv2 event filter (off=True: both off). Returns what the driver applied."""
    cfg = ctypes.create_string_buffer(struct.pack("iii", 0, 0 if off else HWTSTAMP_TX_ON,
                                                  0 if off else HWTSTAMP_FILTER_PTP_V2_EVENT), 12)
    ifr = bytearray(struct.pack("16sP", iface.encode(), ctypes.addressof(cfg)).ljust(40, b"\0"))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        fcntl.ioctl(s.fileno(), SIOCSHWTSTAMP, ifr)
    except OSError as e:
        print(f"{iface}: hardware timestamping not available ({e}); software stamps only", file=sys.stderr)
        return -1, -1
    finally:
        s.close()
    _flags, tx, rx = struct.unpack("iii", cfg.raw)
    return tx, rx


def bpf_udp_dport(iface, port):
    out = subprocess.run(["tcpdump", "-i", iface, "-dd", f"udp dst port {port}"], check=True,
                         capture_output=True, text=True).stdout
    ins = []
    for line in out.strip().splitlines():
        code, jt, jf, k = [int(x, 0) for x in line.strip(" {},").split(",")]
        ins.append(struct.pack("HBBI", code, jt, jf, k))
    prog = ctypes.create_string_buffer(b"".join(ins))
    return prog, struct.pack("HL", len(ins), ctypes.addressof(prog))


def iface_ipv4(iface):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        r = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", iface.encode()))  # SIOCGIFADDR
    finally:
        s.close()
    return socket.inet_ntoa(r[20:24])


def _stopper():
    stop = {"v": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(v=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(v=True))
    return stop


def run_tx(a):
    tx, rx = enable_hwts(a.iface)
    print(f"{a.iface}: hwtstamp tx_type={tx} rx_filter={rx}", file=sys.stderr)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, a.iface.encode())
    src = iface_ipv4(a.iface)
    s.bind((src, PTP_PORT))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(src))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPING, SOF_TX_HARDWARE | SOF_TX_SOFTWARE | SOF_SOFTWARE |
                 SOF_RAW_HARDWARE | SOF_OPT_ID | SOF_OPT_TSONLY | SOF_OPT_TX_SWHW)
    s.setblocking(False)
    rows = {}
    stop = _stopper()

    def drain():
        while True:
            try:
                _d, anc, _f, _a = s.recvmsg(64, 1024, MSG_ERRQUEUE)
            except BlockingIOError:
                return
            sw = hw = None
            seq = None
            for lvl, typ, data in anc:
                if lvl == socket.SOL_SOCKET and typ == SCM_TIMESTAMPING:
                    sw, hw = parse_scm_timestamping(data)
                elif lvl == socket.IPPROTO_IP and typ == IP_RECVERR:
                    _errno, origin, _t, _c, _p, _info, seq = struct.unpack("IBBBBII", data[:16])
                    if origin != SO_EE_ORIGIN_TIMESTAMPING:
                        seq = None
            if seq is None or seq not in rows:
                continue
            if hw:
                rows[seq][1] = hw
            elif sw:
                rows[seq][2] = sw

    period = int(a.interval_us * 1000)
    nxt = time.time_ns()
    seq = 0
    while not stop["v"] and (a.count == 0 or seq < a.count):
        while time.time_ns() < nxt:
            pass
        t_user = time.time_ns()
        rows[seq] = [seq, 0, 0, t_user]
        try:
            s.sendto(build_probe(seq), (PTP_GROUP, PTP_PORT))
        except OSError as e:
            print(f"send {seq}: {e}", file=sys.stderr)
        seq += 1
        nxt += period
        drain()
    end = time.time() + 0.2
    while time.time() < end:
        select.select([], [], [s], 0.01)
        drain()
    with open(a.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["seq", "tx_hw_ns", "tx_sw_ns", "tx_user_ns"])
        w.writerows(rows[k] for k in sorted(rows))
    n_hw = sum(1 for r in rows.values() if r[1])
    print(f"tx probes sent {seq}, hardware stamped {n_hw}", file=sys.stderr)


def run_rx(a):
    tx, rx = enable_hwts(a.iface)
    print(f"{a.iface}: hwtstamp tx_type={tx} rx_filter={rx}", file=sys.stderr)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    _prog, fprog = bpf_udp_dport(a.iface, PTP_PORT)
    s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPING, SOF_RX_HARDWARE | SOF_RX_SOFTWARE | SOF_SOFTWARE |
                 SOF_RAW_HARDWARE)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    s.bind((a.iface, 0))
    s.settimeout(0.2)
    stop = _stopper()
    rows = []
    if a.ready:
        open(a.ready, "w").close()
    while not stop["v"]:
        try:
            fr, anc, _f, addr = s.recvmsg(2048, 1024)
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        t_user = time.time_ns()
        if addr[2] == PACKET_OUTGOING:
            continue
        seq = parse_probe(fr)
        if seq is None:
            continue
        sw = hw = 0
        for lvl, typ, data in anc:
            if lvl == socket.SOL_SOCKET and typ == SCM_TIMESTAMPING:
                sw, hw = parse_scm_timestamping(data)
        rows.append([seq, hw, sw, t_user])
    with open(a.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["seq", "rx_hw_ns", "rx_sw_ns", "rx_user_ns"])
        w.writerows(rows)
    print(f"rx probes {len(rows)}, hardware stamped {sum(1 for r in rows if r[1])}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tx")
    t.add_argument("--iface", required=True)
    t.add_argument("--interval-us", type=float, default=1000.0)
    t.add_argument("--count", type=int, default=0, help="0 = until stopped")
    t.add_argument("--out", required=True)
    r = sub.add_parser("rx")
    r.add_argument("--iface", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--ready", default="", help="file created once the socket is listening")
    h = sub.add_parser("hwts")
    h.add_argument("--iface", required=True)
    h.add_argument("--off", action="store_true", help="switch hardware time stamping off again")
    a = ap.parse_args()
    if a.cmd == "tx":
        run_tx(a)
    elif a.cmd == "rx":
        run_rx(a)
    else:
        print("tx_type=%d rx_filter=%d" % enable_hwts(a.iface, a.off))


if __name__ == "__main__":
    main()
