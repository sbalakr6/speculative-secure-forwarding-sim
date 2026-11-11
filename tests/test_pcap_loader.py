import struct

import numpy as np

from ssf_sim.pcap_loader import read_pcap


def _frame(dst, dport, seq, pad=40):
    payload = struct.pack("<I", seq) + b"\x00" * pad
    udp = struct.pack(">HHHH", 30000, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     bytes([10, 0, 0, 1]), bytes(dst)) + udp
    return b"\x01\x00\x5e\x00\x00\x01" + b"\x02" * 6 + b"\x08\x00" + ip


def test_read_ns_pcap(tmp_path):
    gh = b"\x4d\x3c\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
    pk = [(1, 500, _frame([224, 0, 31, 1], 14310, 7)),
          (1, 1500, _frame([224, 0, 31, 2], 14311, 9)),
          (2, 0, _frame([224, 0, 31, 1], 14310, 8))]
    body = b"".join(struct.pack("<IIII", s, ns, len(f), len(f)) + f for s, ns, f in pk)
    f = tmp_path / "x.pcap"
    f.write_bytes(gh + body)
    r = read_pcap(str(f))
    assert r["ts_ns"].tolist() == [1_000_000_500, 1_000_001_500, 2_000_000_000]
    assert r["chan"].tolist() == [0, 1, 0]
    assert r["seq"].tolist() == [7, 9, 8]
    assert np.all(r["length"] == len(pk[0][2]))
    assert r["channels"][0] == "224.0.31.1:14310"


def test_read_moldudp64_vlan(tmp_path):
    gh = b"\x4d\x3c\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
    payload = b"000010059B" + struct.pack(">QH", 14757701, 1) + b"\x00" * 20
    udp = struct.pack(">HHHH", 26477, 26477, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     bytes([206, 200, 127, 138]), bytes([233, 54, 12, 111])) + udp
    fr = b"\x01\x00\x5e\x36\x0c\x6f" + b"\x02" * 6 + b"\x81\x00\x00\x8d\x08\x00" + ip
    f = tmp_path / "m.pcap"
    f.write_bytes(gh + struct.pack("<IIII", 3, 7, len(fr), len(fr)) + fr)
    r = read_pcap(str(f), proto="moldudp64")
    assert r["seq"].tolist() == [14757701]
    assert r["channels"][0] == "233.54.12.111:26477"
    assert r["ts_ns"].tolist() == [3_000_000_007]


def _udp_frame(payload, dst=(224, 0, 77, 9), port=22009):
    udp = struct.pack(">HHHH", port, port, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     bytes([10, 0, 0, 1]), bytes(dst)) + udp
    return b"\x01\x00\x5e\x00\x4d\x09" + b"\x02" * 6 + b"\x08\x00" + ip


def _one(tmp_path, fr, proto):
    gh = b"\x4d\x3c\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
    f = tmp_path / f"{proto}.pcap"
    f.write_bytes(gh + struct.pack("<IIII", 1, 0, len(fr), len(fr)) + fr)
    return read_pcap(str(f), proto=proto)


def test_read_pillar(tmp_path):
    pl = struct.pack("<HBBI", 58, 0x0B, 1, 129851) + b"\x00" * 50
    assert _one(tmp_path, _udp_frame(pl), "pillar")["seq"].tolist() == [129851]


def test_read_eobi(tmp_path):
    pl = struct.pack("<HHII", 32, 13004, 0xFFFFFFFF, 29562964) + b"\x00" * 20
    assert _one(tmp_path, _udp_frame(pl), "eobi")["seq"].tolist() == [29562964]
