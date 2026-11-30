"""Offline checks of the Phase 0 testbed tools (traffic builder and analyzer); no root or network needed."""
import csv
import json
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
P0 = os.path.join(os.path.dirname(HERE), "testbed", "phase0")
sys.path.insert(0, P0)

from pcapio import PcapWriter, iter_frames, udp_view  # noqa: E402


def _udp_frame(i, vlan=False):
    payload = struct.pack("<I", i) + bytes(40)
    ip = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + 8 + len(payload), 0, 0, 64, 17, 0,
                               bytes([10, 0, 0, 1]), bytes([233, 54, 12, 1])))
    udp = struct.pack(">HHHH", 5000, 26400, 8 + len(payload), 0)
    eth = bytes(6) + bytes([2, 0, 0, 0, 0, 1])
    eth += (b"\x81\x00\x00\x8d" if vlan else b"") + b"\x08\x00"
    return eth + bytes(ip) + udp + payload


def test_traffic_and_analyzer(tmp_path):
    src = tmp_path / "src.pcap"
    w = PcapWriter(str(src))
    t0 = 1_700_000_000_000_000_000
    for i in range(20000):
        w.write(t0 + i * 200_000, _udp_frame(i, vlan=True))  # 5,000 pps for 4 s
    w.close()
    out = tmp_path / "tr"
    subprocess.run([sys.executable, os.path.join(P0, "make_traffic.py"), str(src), "--duration", "4",
                    "--episodes", "6", "--out", str(out)], check=True, capture_output=True)
    meta = json.load(open(str(out) + "_meta.json"))
    assert meta["benign_frames"] == 20000 and meta["attack_frames"] == 30
    truth = list(csv.DictReader(open(str(out) + "_truth.csv")))
    frames = list(iter_frames(str(out) + ".pcap"))
    assert all(f[12:14] == b"\x08\x00" for _, f in frames)  # VLAN tags stripped
    assert sum(b"SSF-PHASE0-ATTACK" in f for _, f in frames) == 30
    assert all(udp_view(f) for _, f in frames)

    # Fake run: replayer sends at t, consumer receives at t + 5 us; attack sources are blocked
    # 120 us after their first frame, so later attack frames are not delivered.
    run = tmp_path / "run"
    run.mkdir()
    (run / "config.json").write_text(json.dumps({"mode": "ssf", "speed": 1, "hold_us": 2000}))
    (run / "truth.csv").write_text(open(str(out) + "_truth.csv").read())
    first = {}
    for t in truth:
        first.setdefault(t["src_ip"], int(t["ts_ns"]))
    rep, cons = PcapWriter(str(run / "rep.pcap")), PcapWriter(str(run / "cons.pcap"))
    for ts, f in frames:
        rep.write(ts, f)
        v = udp_view(f)
        src_ip = ".".join(map(str, v[0]))
        if src_ip in first and ts > first[src_ip] + 120_000:
            continue
        cons.write(ts + 5_000, f)
    rep.close()
    cons.close()
    with open(run / "controller.jsonl", "w") as c:
        for s, t in first.items():
            c.write(json.dumps({"src_ip": s, "eve_pkt_ts_ns": t + 1000, "t_read_ns": t + 100_000,
                                "t_enforced_ns": t + 120_000}) + "\n")
    import analyze
    r = analyze.analyze(str(run))
    assert r["benign_lost"] == 0
    assert abs(r["benign_latency_us"]["p99"] - 5.0) < 1e-6
    assert r["attack"]["episodes_detected"] == 6
    assert r["attack"]["frames_delivered"] == 18  # frames at 0, 50, 100 us of each 5-frame episode
    assert r["attack"]["leaked_after_enforce"] == 0
    assert r["attack"]["bound_violations"] == 0
    assert abs(r["attack"]["detect_us"]["p50"] - 100.0) < 1e-6


def test_traffic_beacons(tmp_path):
    sys.path.insert(0, P0)
    import make_traffic as mt
    src = tmp_path / "src.pcap"
    w = PcapWriter(str(src))
    t0 = 1_700_000_000_000_000_000
    for i in range(5000):
        w.write(t0 + i * 200_000, _udp_frame(i, vlan=True))  # 1 s
    w.close()
    out = tmp_path / "tb"
    subprocess.run([sys.executable, os.path.join(P0, "make_traffic.py"), str(src), "--duration", "1",
                    "--episodes", "0", "--beacon-us", "100", "--out", str(out)], check=True, capture_output=True)
    meta = json.load(open(str(out) + "_meta.json"))
    ns = [mt.parse_beacon(f) for _, f in iter_frames(str(out) + ".pcap")]
    ns = [n for n in ns if n is not None]
    assert meta["beacons"] == len(ns) and 9990 <= len(ns) <= 10000
    assert ns == sorted(ns) and ns[0] == 1  # in time order, numbered from 1
