"""Read Databento raw PCAPs (.pcap or .pcap.zst) of exchange multicast traffic.

Supported framing (proto argument):
  "mdp3"      : CME Globex MDP 3.0, MsgSeqNum = first 4 bytes of UDP payload (little endian)
  "moldudp64" : Nasdaq TotalView-ITCH over MoldUDP64, sequence = payload bytes 10..18 (big endian)
  "pillar"    : NYSE XDP / Pillar, packet header SeqNum = payload bytes 4..8 (little endian)
  "eobi"      : Eurex EOBI, PacketHeader ApplSeqNum = payload bytes 8..12 (little endian)
  "iextp"     : IEX-TP v1 (IEX DEEP / TOPS / DEEP+), FirstMessageSequenceNumber = payload
                bytes 24..32 (little endian)

Both classic pcap and pcapng (Enhanced Packet Blocks, as used by IEX HIST files) are read;
input may be plain, .zst, .gz, or "-" (stdin, plain or gzip-compressed).


Extracts, per UDP packet:
  ts_ns   : capture timestamp (ns since epoch, Databento PTP hardware timestamp)
  chan    : index of the (multicast group, UDP port) pair = one MDP 3.0 channel feed
  seq     : packet sequence number from the feed framing header (see proto)
  length  : captured frame length (bytes)

Only metadata is extracted. Payload bytes are never stored, and no raw data is written
back to disk. Requires `pip install zstandard` for .zst files.
"""
import struct

import numpy as np

PCAP_NS = b"\x4d\x3c\xb2\xa1"
PCAP_US = b"\xd4\xc3\xb2\xa1"


def _open(path):
    import sys
    f = sys.stdin.buffer if path in ("-", "-.gz") else open(path, "rb")
    if path.endswith(".zst"):
        import zstandard
        return zstandard.ZstdDecompressor().stream_reader(f, read_size=1 << 22)
    if path.endswith(".gz") or path == "-.gz":
        import gzip
        return gzip.GzipFile(fileobj=f)
    return f


PCAPNG = b"\x0a\x0d\x0d\x0a"
SEQ = {"mdp3": ("<I", 8), "moldudp64": (">Q", 18), "pillar": ("<I", 12), "eobi": ("<I", 16),
       "iextp": ("<Q", 32)}


def read_pcap(path, max_packets=None, chunk=1 << 24, start_ns=None, end_ns=None, proto="mdp3"):
    r = _open(path)
    head = r.read(4)
    if head == PCAPNG:
        return _read_pcapng(r, head, max_packets, chunk, start_ns, end_ns, proto)
    gh = head + r.read(20)
    magic = gh[:4]
    if magic not in (PCAP_NS, PCAP_US):
        raise ValueError("unsupported pcap format (pcapng not supported)")
    frac_mul = 1 if magic == PCAP_NS else 1000

    ts_l, ch_l, sq_l, ln_l = [], [], [], []
    groups = {}
    buf = b""
    n = 0
    unpack_rec = struct.Struct("<IIII").unpack_from
    if proto not in SEQ:
        raise ValueError(f"unknown proto {proto}")
    st = struct.Struct(SEQ[proto][0])
    unpack_seq, s_off, s_len = st.unpack_from, SEQ[proto][1], st.size
    done = False
    while not done:
        data = r.read(chunk)
        if not data:
            break
        buf = buf + data if buf else data
        mv = memoryview(buf)
        off, L = 0, len(buf)
        ts_a, ch_a, sq_a, ln_a = [], [], [], []
        while off + 16 <= L:
            sec, frac, cl, ol = unpack_rec(mv, off)
            if off + 16 + cl > L:
                break
            p = off + 16
            off = p + cl
            t = sec * 1_000_000_000 + frac * frac_mul
            if start_ns is not None and t < start_ns:
                continue
            if end_ns is not None and t >= end_ns:
                done = True
                break
            # Ethernet (optionally 802.1Q) -> IPv4 -> UDP
            et = mv[p + 12] << 8 | mv[p + 13]
            e = p + 14
            if et == 0x8100:
                et = mv[p + 16] << 8 | mv[p + 17]
                e += 4
            if et != 0x0800 or mv[e + 9] != 17:
                continue
            ihl = (mv[e] & 0x0F) * 4
            dst = bytes(mv[e + 16:e + 20])
            u = e + ihl
            dport = mv[u + 2] << 8 | mv[u + 3]
            key = (dst, dport)
            c = groups.get(key)
            if c is None:
                c = groups[key] = len(groups)
            ts_a.append(t)
            ch_a.append(c)
            sq_a.append(unpack_seq(mv, u + s_off)[0] if cl >= u + s_off + s_len - p else 0)
            ln_a.append(ol)
            n += 1
            if max_packets and n >= max_packets:
                done = True
                break
        ts_l.append(np.array(ts_a, np.int64)); ch_l.append(np.array(ch_a, np.int16))
        sq_l.append(np.array(sq_a, np.uint64)); ln_l.append(np.array(ln_a, np.uint16))
        buf = bytes(mv[off:])
        del mv
    names = {v: f"{'.'.join(map(str, k[0]))}:{k[1]}" for k, v in groups.items()}
    return dict(ts_ns=np.concatenate(ts_l), chan=np.concatenate(ch_l), seq=np.concatenate(sq_l),
                length=np.concatenate(ln_l), channels=names)


def _udp_fields(mv, p, cl, unpack_seq, s_off, s_len):
    """Return (dst, dport, seq) for an Ethernet/IPv4/UDP frame at mv[p:p+cl], else None."""
    et = mv[p + 12] << 8 | mv[p + 13]
    e = p + 14
    if et == 0x8100:
        et = mv[p + 16] << 8 | mv[p + 17]
        e += 4
    if et != 0x0800 or mv[e + 9] != 17:
        return None
    ihl = (mv[e] & 0x0F) * 4
    u = e + ihl
    dport = mv[u + 2] << 8 | mv[u + 3]
    seq = unpack_seq(mv, u + s_off)[0] if cl >= u + s_off + s_len - p else 0
    return bytes(mv[e + 16:e + 20]), dport, seq


def _read_pcapng(r, head, max_packets, chunk, start_ns, end_ns, proto):
    st = struct.Struct(SEQ[proto][0])
    unpack_seq, s_off, s_len = st.unpack_from, SEQ[proto][1], st.size
    u32 = struct.Struct("<I").unpack_from
    epb = struct.Struct("<IIIII").unpack_from
    buf = head + r.read(chunk)
    if buf[8:12] != b"\x4d\x3c\x2b\x1a":
        raise ValueError("big-endian pcapng not supported")
    ifaces = []  # (linktype, ns_per_tick)
    groups = {}
    ts_l, ch_l, sq_l, ln_l = [], [], [], []
    n, done = 0, False
    while not done:
        mv = memoryview(buf)
        off, L = 0, len(buf)
        ts_a, ch_a, sq_a, ln_a = [], [], [], []
        while off + 12 <= L:
            btype, blen = u32(mv, off)[0], u32(mv, off + 4)[0]
            if off + blen > L:
                break
            b = off
            off += blen
            if btype == 6:
                if_id, hi, lo, cl, ol = epb(mv, b + 8)
                lt, mul = ifaces[if_id]
                t = ((hi << 32) | lo) * mul
                if start_ns is not None and t < start_ns:
                    continue
                if end_ns is not None and t >= end_ns:
                    done = True
                    break
                if lt != 1:
                    continue
                f = _udp_fields(mv, b + 28, cl, unpack_seq, s_off, s_len)
                if f is None:
                    continue
                key = (f[0], f[1])
                c = groups.get(key)
                if c is None:
                    c = groups[key] = len(groups)
                ts_a.append(t); ch_a.append(c); sq_a.append(f[2]); ln_a.append(ol)
                n += 1
                if max_packets and n >= max_packets:
                    done = True
                    break
            elif btype == 1:
                lt = mv[b + 8] | mv[b + 9] << 8
                mul = 1000  # default if_tsresol = 10^-6 s
                o, end = b + 16, b + blen - 4
                while o + 4 <= end:
                    code, ln = mv[o] | mv[o + 1] << 8, mv[o + 2] | mv[o + 3] << 8
                    if code == 0:
                        break
                    if code == 9:
                        v = mv[o + 4]
                        mul = 10 ** (9 - v) if not v & 0x80 and v <= 9 else 1
                    o += 4 + ((ln + 3) & ~3)
                ifaces.append((lt, mul))
            elif btype == 0x0A0D0D0A:
                ifaces = []
        ts_l.append(np.array(ts_a, np.int64)); ch_l.append(np.array(ch_a, np.int16))
        sq_l.append(np.array(sq_a, np.uint64)); ln_l.append(np.array(ln_a, np.uint16))
        rest = bytes(mv[off:])
        del mv
        if done:
            break
        data = r.read(chunk)
        if not data:
            break
        buf = rest + data
    names = {v: f"{'.'.join(map(str, k[0]))}:{k[1]}" for k, v in groups.items()}
    return dict(ts_ns=np.concatenate(ts_l), chan=np.concatenate(ch_l), seq=np.concatenate(sq_l),
                length=np.concatenate(ln_l), channels=names)


def arrivals_us(pk, start_ns, window_us):
    """Benign arrival times (us, relative to start_ns) inside [start, start + window)."""
    t = (pk["ts_ns"] - start_ns) / 1_000.0
    m = (t >= 0) & (t < window_us)
    return np.sort(t[m]), pk["chan"][m]
