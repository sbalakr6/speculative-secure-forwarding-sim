"""Offline checks of the two-server testbed tools (probe format and analyzer); no root or NIC needed."""
import csv
import json
import os
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TH = os.path.join(os.path.dirname(HERE), "testbed", "twohost")
sys.path.insert(0, TH)

import probe  # noqa: E402


def _probe_frame(seq):
    p = probe.build_probe(seq)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + len(p), 0, 0, 1, 17, 0, bytes([10, 10, 10, 1]),
                     bytes([224, 0, 1, 129]))
    udp = struct.pack(">HHHH", 319, 319, 8 + len(p), 0)
    return bytes.fromhex("01005e000181") + bytes(6) + b"\x08\x00" + ip + udp + p


def test_probe_roundtrip():
    for seq in (0, 1, 65535, 65536, 2 ** 40 + 7):
        f = _probe_frame(seq)
        assert probe.parse_probe(f) == seq
        p = probe.build_probe(seq)
        assert len(p) == 44 and p[0] & 0x0F == 0 and p[1] == 2  # PTPv2 Sync, the X710 RX filter matches it
    other = bytearray(_probe_frame(5))
    other[-24:-16] = b"OTHERCLK"  # foreign PTP clock identity is ignored
    assert probe.parse_probe(bytes(other)) is None


def test_scm_timestamping_parse():
    data = struct.pack("qqqqqq", 10, 5, 0, 0, 20, 7)
    assert probe.parse_scm_timestamping(data) == (10_000_000_005, 20_000_000_007)


def test_twohost_analyzer(tmp_path):
    # Build a Phase 0 style run with the Phase 0 test, then add probe, clock and NIC files.
    sys.path.insert(0, HERE)
    import test_phase0
    test_phase0.test_traffic_and_analyzer(tmp_path)
    run = tmp_path / "run"
    cfg = json.loads((run / "config.json").read_text())
    cfg.update(probe_us=1000, testbed="two-server")
    (run / "config.json").write_text(json.dumps(cfg))
    t0 = 1_800_000_000_000_000_000
    with open(run / "probe_tx.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["seq", "tx_hw_ns", "tx_sw_ns", "tx_user_ns"])
        for s in range(1000):
            w.writerow([s, t0 + s * 1_000_000, t0 + s * 1_000_000 - 3000, t0 + s * 1_000_000 - 9000])
    with open(run / "probe_rx.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["seq", "rx_hw_ns", "rx_sw_ns", "rx_user_ns"])
        for s in range(999):  # last probe lost
            hw = t0 + s * 1_000_000 + 4_000 + (s % 10) * 100  # 4.0 .. 4.9 us
            w.writerow([s, hw, hw + 2000, hw + 8000])
    (run / "clock").mkdir()
    (run / "clock" / "phc2sys_A0.log").write_text(
        "".join(f"phc2sys[1.0]: eno1np0 sys offset {(-1) ** i * (i % 7)} s2 freq -1 delay 500\n" for i in range(100)))
    (run / "clock" / "phc2sys_A1.log").write_text("phc2sys[1.0]: eno2np1 sys offset 12 s2 freq -1 delay 500\n")
    (run / "clock" / "ptp4l_slave.log").write_text("ptp4l[2.0]: master offset -3 s2 freq +4 path delay 600\n")
    (run / "ethtool_A0_before.txt").write_text("NIC statistics:\n     rx_dropped: 0\n     tx_bytes: 10\n")
    (run / "ethtool_A0_after.txt").write_text("NIC statistics:\n     rx_dropped: 4\n     tx_bytes: 99\n")
    import analyze_twohost
    r = analyze_twohost.analyze(str(run))
    p = r["probe"]
    assert p["sent"] == 1000 and p["received"] == 999 and p["lost"] == 1
    assert abs(p["probe_hw_us"]["min"] - 4.0) < 1e-9 and abs(p["probe_hw_us"]["max"] - 4.9) < 1e-9
    assert abs(p["probe_sw_us"]["p50"] - (p["probe_hw_us"]["p50"] + 5.0)) < 1e-9
    assert r["clock"]["phc2sys_A0"]["max_ns"] == 6 and r["clock"]["phc2sys_B1"] is None
    assert r["probe_hw_error_bound_ns_p99"] == 6 + 12
    assert r["nic"]["A0"] == {"rx_dropped": 4}
    assert r["attack"]["leaked_after_enforce"] == 0

    # Calibration subtraction: a direct-cable run with a 1 us floor.
    cal = tmp_path / "calib"
    shutil.copytree(run, cal)
    os.remove(cal / "summary.json")
    rows = list(csv.reader(open(cal / "probe_rx.csv")))
    with open(cal / "probe_rx.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(rows[0])
        for s, hw, sw, u in rows[1:]:
            w.writerow([s, int(hw) - 3000 - (int(s) % 10) * 100, sw, u])
    out = subprocess.run([sys.executable, os.path.join(TH, "analyze_twohost.py"), "--calib", str(cal), str(run)],
                         check=True, capture_output=True, text=True).stdout
    s = json.load(open(run / "summary.json"))
    assert abs(s["probe"]["dut_added_hw_us_p50"] - (s["probe"]["probe_hw_us"]["p50"] - 1.0)) < 1e-9
    assert "| run |" in out


def test_stall_events_groups_release_pattern():
    import importlib.util, os
    spec = importlib.util.spec_from_file_location(
        "a2", os.path.join(os.path.dirname(__file__), "..", "testbed", "twohost", "analyze_twohost.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    t0 = 1_700_000_000_000_000_000
    seq = [(i, t0 + i * 1_000_000, 11.0) for i in range(100)]
    for k, i in enumerate(range(40, 48)):
        seq[i] = (i, seq[i][1], 8000.0 - 1000 * k + 20)
    seq[80] = (80, seq[80][1], 500.0)
    ev = m.stall_events(seq, t0, None, "/nonexistent")
    assert [e["first_seq"] for e in ev] == [40, 80]
    assert ev[0]["probes"] == 8 and ev[0]["peak_us"] == 8020.0 and ev[0]["probe_t_s"] == 0.04
    assert ev[0]["replay_offset_s"] is None


def test_beacon_roundtrip():
    sys.path.insert(0, os.path.join(os.path.dirname(TH), "phase0"))
    import make_traffic as mt
    tmpl = _probe_frame(3)  # any IPv4/UDP frame works as a template
    for n in (1, 42, 9_999_999_999):
        b = mt.make_beacon(tmpl, n)
        assert mt.parse_beacon(b) == n
        assert len(b) >= 60
    assert mt.parse_beacon(tmpl) is None


def test_gate_policies(tmp_path):
    """Hand-built gate timeline: the watermark releases benign orders fast; a 5-frame detector lets the
    watermark release early attack orders, and the new-flow settle of the hybrid blocks them."""
    import analyze_twohost as at
    ms = 1_000_000
    first_seen = {"1.1.1.1": 0, "10.66.0.1": 1000 * ms}
    orders = [[900 * ms, "1.1.1.1", False, 10]]
    # attack frames at 1000, 1000.05 ... ms; detection (invalidation) arrives at 1000.5 ms
    for k in range(5):
        orders.append([1000 * ms + k * 50_000, "10.66.0.1", True, 20 + k])
    wms = [[10, 900 * ms + 300_000]] + [[20 + k, 1000 * ms + k * 50_000 + 100_000] for k in range(5)]
    ev = dict(orders=orders, watermarks=wms, invalidations=[["10.66.0.1", 1000 * ms + 500_000]],
              beacons_seen=[], first_seen=first_seen)
    json.dump(ev, open(tmp_path / "gate_events.json", "w"))
    p = at.policies(str(tmp_path))
    assert p["watermark"]["benign_delay_us"]["p50"] == 300.0
    # every attack order is cleared 100 us after creation, before the invalidation at +500 us
    assert p["watermark"]["tainted_released"] == 5
    assert p["hold_2000us"]["tainted_blocked"] == 5
    assert p["hybrid_1000us"]["tainted_blocked"] == 5
    assert p["hold_0us"]["tainted_released"] == 5
