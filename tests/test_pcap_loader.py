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
