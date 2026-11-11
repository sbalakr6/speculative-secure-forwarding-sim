"""Minimal pcap / pcapng frame reader and nanosecond pcap writer (standard library only).

Input may be plain, .zst (needs `pip install zstandard`) or .gz. Frames are yielded as
(ts_ns, frame_bytes). Used by the Phase 0 traffic builder and analyzer.
"""
import gzip
import struct

PCAP_NS = b"\x4d\x3c\xb2\xa1"
PCAP_US = b"\xd4\xc3\xb2\xa1"
PCAPNG = b"\x0a\x0d\x0d\x0a"


def _open(path):
    f = open(path, "rb")
    if path.endswith(".zst"):
        import zstandard
        return zstandard.ZstdDecompressor().stream_reader(f, read_size=1 << 22)
    if path.endswith(".gz"):
        return gzip.GzipFile(fileobj=f)
    return f


def _read_exact(r, n):
    b = bytearray()
    while len(b) < n:
        c = r.read(n - len(b))
        if not c:
            break
        b += c
    return bytes(b)


def iter_frames(path):
    r = _open(path)
    head = _read_exact(r, 4)
    if head == PCAPNG:
        yield from _iter_pcapng(r, head)
        return
    gh = head + _read_exact(r, 20)
    if gh[:4] not in (PCAP_NS, PCAP_US):
        raise ValueError(f"{path}: not a little-endian pcap/pcapng file")
    mul = 1 if gh[:4] == PCAP_NS else 1000
    while True:
        h = _read_exact(r, 16)
        if len(h) < 16:
            return
        sec, frac, incl, _orig = struct.unpack("<IIII", h)
        data = _read_exact(r, incl)
        if len(data) < incl:
            return
        yield sec * 1_000_000_000 + frac * mul, data


def _iter_pcapng(r, head):
    # Section Header Block already started; read its length and skip it.
    blen = struct.unpack("<I", _read_exact(r, 4))[0]
    _read_exact(r, blen - 8)
    tsres = {}
    nif = 0
    while True:
        h = _read_exact(r, 8)
        if len(h) < 8:
            return
        btype, blen = struct.unpack("<II", h)
        body = _read_exact(r, blen - 8)
        if btype == 1:  # Interface Description Block
            res = 1000  # default microseconds -> ns multiplier
            opts = body[8:-4]
            i = 0
            while i + 4 <= len(opts):
                code, ln = struct.unpack("<HH", opts[i:i + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = opts[i + 4]
                    res = 10 ** 9 // (10 ** v) if not v & 0x80 else 10 ** 9 // (2 ** (v & 0x7F))
                i += 4 + ((ln + 3) & ~3)
            tsres[nif] = res
            nif += 1
        elif btype == 6:  # Enhanced Packet Block
            ifid, th, tl, cap, _orig = struct.unpack("<IIIII", body[:20])
            ts = ((th << 32) | tl) * tsres.get(ifid, 1000)
            yield ts, body[20:20 + cap]
        elif btype == 0x0A0D0D0A:
            tsres, nif = {}, 0


class PcapWriter:
    """Writes classic pcap with nanosecond timestamps (magic a1b23c4d), Ethernet link type."""

    def __init__(self, path):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 1))

    def write(self, ts_ns, frame):
        self.f.write(struct.pack("<IIII", ts_ns // 1_000_000_000, ts_ns % 1_000_000_000, len(frame), len(frame)))
        self.f.write(frame)

    def close(self):
        self.f.close()


def udp_view(frame):
    """Return (src_ip, dst_ip, sport, dport, payload_offset) for IPv4/UDP Ethernet frames, else None."""
    off = 12
    et = struct.unpack(">H", frame[off:off + 2])[0]
    off += 2
    while et == 0x8100:
        et = struct.unpack(">H", frame[off + 2:off + 4])[0]
        off += 4
    if et != 0x0800 or len(frame) < off + 28:
        return None
    ihl = (frame[off] & 0x0F) * 4
    if frame[off + 9] != 17:
        return None
    src = frame[off + 12:off + 16]
    dst = frame[off + 16:off + 20]
    u = off + ihl
    sport, dport = struct.unpack(">HH", frame[u:u + 4])
    return src, dst, sport, dport, u + 8
