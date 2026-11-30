"""Analyze one two-server SSF run, or compare several.

  python3 analyze_twohost.py runs/20261126T150000Z-ssf
  python3 analyze_twohost.py --compare runs/*        # markdown table
  python3 analyze_twohost.py --calib runs/X-calib runs/*   # subtract the direct-cable floor

Adds to the Phase 0 analysis (software timestamps of every replayed frame, containment, gate):
  probe_hw_us   one-way latency of PTP-format probes from NIC hardware stamps (A0 TX PHC -> A1 RX PHC),
                both PHCs locked to server-1 CLOCK_REALTIME by phc2sys. This is the hardware number.
  probe_sw_us   the same probes with kernel software stamps, to relate the two timing sources.
  clock         servo offsets logged during the run (phc2sys on A0/A1, ptp4l and phc2sys on server-2).
                The hardware latency error bound is about |A0 offset| + |A1 offset|; server-2 offsets
                bound the error of controller (detection / enforcement) times.
  nic           X710 drop and error counter increases on A0, A1, B0 and B1.
"""
import argparse
import csv
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "phase0"))
import analyze as p0  # noqa: E402

NIC_KEYS = re.compile(r"(drop|discard|error|miss|fault|no_buff|timeout|busy|skipped)", re.I)


def stats(v):
    if not v:
        return dict(n=0, p50=None, p99=None, **{"p99.9": None}, max=None, min=None, mean=None)
    return dict(n=len(v), p50=round(p0.pct(v, 50), 3), p99=round(p0.pct(v, 99), 3),
                **{"p99.9": round(p0.pct(v, 99.9), 3)}, max=round(max(v), 3), min=round(min(v), 3),
                mean=round(sum(v) / len(v), 3))


def probes(run):
    tx = {}
    rx = {}
    tp, rp = os.path.join(run, "probe_tx.csv"), os.path.join(run, "probe_rx.csv")
    if not (os.path.exists(tp) and os.path.exists(rp)):
        return None
    for r in csv.DictReader(open(tp)):
        tx[int(r["seq"])] = r
    for r in csv.DictReader(open(rp)):
        rx.setdefault(int(r["seq"]), r)
    hw, sw = [], []
    hw_seq = []
    for s, r in sorted(rx.items()):
        t = tx.get(s)
        if not t:
            continue
        if int(t["tx_hw_ns"]) and int(r["rx_hw_ns"]):
            hw.append((int(r["rx_hw_ns"]) - int(t["tx_hw_ns"])) / 1000)
            hw_seq.append((s, int(t["tx_hw_ns"]), hw[-1]))
        if int(t["tx_sw_ns"]) and int(r["rx_sw_ns"]):
            sw.append((int(r["rx_sw_ns"]) - int(t["tx_sw_ns"])) / 1000)
    t0 = hw_seq[0][1] if hw_seq else 0
    rep0 = first_frame_ns(os.path.join(run, "rep.pcap"))
    rep_end = (rep0 or 0) + replay_seconds(run) * 1_000_000_000
    events = stall_events(hw_seq, t0, rep0, os.path.join(run, "rep.pcap"))
    outliers = [dict(seq=s, t_s=round((t - t0) / 1e9, 3), us=round(v, 3)) for s, t, v in hw_seq if v > 100]
    return dict(sent=len(tx), received=len(rx), lost=len(tx) - len(rx),
                hw_over_50us=sum(1 for v in hw if v > 50), hw_over_100us=len(outliers),
                hw_outliers_over_100us=sorted(outliers, key=lambda o: -o["us"])[:20],
                replay_start_after_first_probe_s=round((rep0 - t0) / 1e9, 3) if rep0 and t0 else None,
                stall_events=events,
                tx_hw_stamped=sum(1 for r in tx.values() if int(r["tx_hw_ns"])),
                rx_hw_stamped=sum(1 for r in rx.values() if int(r["rx_hw_ns"])),
                probe_hw_us=stats(hw), probe_sw_us=stats(sw),
                probe_hw_us_during_replay=stats([v for _, t, v in hw_seq if rep0 and rep0 <= t <= rep_end]),
                probe_hw_us_outside_replay=stats([v for _, t, v in hw_seq if not (rep0 and rep0 <= t <= rep_end)]))


def replay_seconds(run):
    try:
        m = re.search(r"sent in ([\d.]+) seconds", open(os.path.join(run, "tcpreplay.txt")).read())
        return float(m.group(1)) if m else 0.0
    except OSError:
        return 0.0


def first_frame_ns(path):
    try:
        for ts, _ in p0.iter_frames(path):
            return ts
    except OSError:
        return None
    return None


def stall_events(hw_seq, t0, rep0, rep_path, thr_us=100.0):
    """Group consecutive probes over thr_us into events.

    A path that stops forwarding for S ms and then releases its queue shows probes sent 1 ms apart
    with latency falling by about 1 ms per probe; the first probe's latency approximates S and
    first_tx + latency is the release time. For each event, report the replay offset and wall-clock
    time (server-1 CLOCK_REALTIME, which the PHCs follow) so it can be matched against server-2 kernel
    logs, and the replayed frame rate (frames per ms) in the 20 ms before the stall started.
    """
    ev, cur, last = [], None, None
    for s, t, v in hw_seq:
        if v > thr_us:
            if cur is None or s - last > 2:
                cur = dict(first_seq=s, tx_ns=t, peak_us=v, probes=0)
                ev.append(cur)
            cur["probes"] += 1
            cur["peak_us"] = max(cur["peak_us"], v)
            last = s
    import datetime
    for e in ev:
        t = e.pop("tx_ns")
        e["peak_us"] = round(e["peak_us"], 1)
        e["probe_t_s"] = round((t - t0) / 1e9, 3)
        e["replay_offset_s"] = round((t - rep0) / 1e9, 3) if rep0 else None
        e["utc"] = datetime.datetime.fromtimestamp(t / 1e9, datetime.timezone.utc).isoformat(timespec="milliseconds")
        e["_t"] = t
    if ev and rep0:
        win = [(e["_t"] - 20_000_000, e["_t"]) for e in ev]
        cnt = [0] * len(ev)
        mx = [0] * len(ev)
        per = [dict() for _ in ev]
        lo, hi = min(w[0] for w in win), max(w[1] for w in win)
        for ts, _ in p0.iter_frames(rep_path):
            if ts < lo:
                continue
            if ts > hi:
                break
            for i, (a, b) in enumerate(win):
                if a <= ts < b:
                    cnt[i] += 1
                    ms = (ts - a) // 1_000_000
                    per[i][ms] = per[i].get(ms, 0) + 1
        for i, e in enumerate(ev):
            e["replayed_frames_20ms_before"] = cnt[i]
            e["max_frames_per_ms_20ms_before"] = max(per[i].values()) if per[i] else 0
    for e in ev:
        e.pop("_t", None)
    return ev


def servo_offsets(path):
    v = []
    try:
        for line in open(path):
            m = re.search(r" offset\s+(-?\d+)", line) or re.search(r": rms\s+\d+\s+max\s+(-?\d+)", line)
            if m:
                v.append(abs(int(m.group(1))))
    except OSError:
        return None
    if not v:
        return None
    return dict(samples=len(v), p50_ns=p0.pct(v, 50), p99_ns=p0.pct(v, 99), max_ns=max(v))


def ethtool_delta(before, after):
    def rd(p):
        d = {}
        try:
            for line in open(p):
                k, _, val = line.strip().partition(":")
                if val.strip().lstrip("-").isdigit():
                    d[k.strip()] = int(val)
        except OSError:
            return None
        return d
    b, a = rd(before), rd(after)
    if b is None or a is None:
        return None
    return {k: a[k] - b.get(k, 0) for k in a if NIC_KEYS.search(k) and a[k] - b.get(k, 0) != 0}


def analyze(run, calib=None):
    out = p0.analyze(run)
    cfg = json.load(open(os.path.join(run, "config.json")))
    out["testbed"] = "two-server (server-1 replay/consume, server-2 DUT), X710 10GbE direct DAC links"
    out["timing_note"] = ("benign_latency_us uses server-1 kernel software timestamps (A0 out -> A1 in); "
                          "probe.probe_hw_us uses X710 hardware timestamps on PTP-format probes")
    out["probe_interval_us"] = cfg.get("probe_us")
    out["probe"] = probes(run)
    out["clock"] = {n: servo_offsets(os.path.join(run, "clock", n + ".log"))
                    for n in ("phc2sys_A0", "phc2sys_A1", "ptp4l_slave", "phc2sys_B1")}
    ca, cb = out["clock"]["phc2sys_A0"], out["clock"]["phc2sys_A1"]
    out["probe_hw_error_bound_ns_p99"] = (ca["p99_ns"] + cb["p99_ns"]) if ca and cb else None
    out["nic"] = {
        "A0": ethtool_delta(*(os.path.join(run, f"ethtool_A0_{x}.txt") for x in ("before", "after"))),
        "A1": ethtool_delta(*(os.path.join(run, f"ethtool_A1_{x}.txt") for x in ("before", "after"))),
        "B0": ethtool_delta(*(os.path.join(run, "dut", f"ethtool_B0_{x}.txt") for x in ("before", "after"))),
        "B1": ethtool_delta(*(os.path.join(run, "dut", f"ethtool_B1_{x}.txt") for x in ("before", "after"))),
    }
    if calib and out["probe"] and calib.get("probe"):
        floor = calib["probe"]["probe_hw_us"]["p50"]
        if floor is not None and out["probe"]["probe_hw_us"]["p50"] is not None:
            out["probe"]["dut_added_hw_us_p50"] = round(out["probe"]["probe_hw_us"]["p50"] - floor, 3)
            out["probe"]["dut_added_hw_us_p99"] = round(out["probe"]["probe_hw_us"]["p99"] - floor, 3)
            out["probe"]["calib_run"] = calib["run"]
    warn = []
    if cfg.get("mode") == "ssf" and out["attack"].get("episodes_detected") and not out["gate"].get("invalidations"):
        warn.append("gate received no invalidations although the controller detected episodes "
                    "(check that UDP to the gate port reaches server-1, e.g. ufw)")
    out["gate_invalidations"] = out["gate"].get("invalidations", 0)
    out["warnings"] = warn
    for w in warn:
        print("WARNING:", w, file=sys.stderr)
    json.dump(out, open(os.path.join(run, "summary.json"), "w"), indent=2)
    return out


def table(rows):
    f = p0.fmt
    h = ("| Run | Mode | Speed | Probe HW p50 / p99 / max (us) | DUT added HW p50 / p99 (us) | Frame SW p50 / p99 (us) | "
         "Benign lost | Attack delivered | Detect p50 (us) | Enforce p50 (us) | Leaks after enforce | "
         "Tainted released / blocked | Clock A0/A1 p99 (ns) |")
    lines = [h, "|" + "---|" * 13]
    for r in rows:
        pr = r.get("probe") or {}
        ph = pr.get("probe_hw_us") or {}
        b, a, g, c = r["benign_latency_us"], r["attack"], r["gate"], r.get("clock") or {}
        ck = "/".join(str((c.get(k) or {}).get("p99_ns", "-")) for k in ("phc2sys_A0", "phc2sys_A1"))
        lines.append(
            f"| {r['run']} | {r['mode']} | x{r['speed']} | {f(ph.get('p50'), 2)} / {f(ph.get('p99'), 2)} / "
            f"{f(ph.get('max'), 2)} | {f(pr.get('dut_added_hw_us_p50'), 2)} / {f(pr.get('dut_added_hw_us_p99'), 2)} | "
            f"{f(b['p50'])} / {f(b['p99'])} | {r['benign_lost']:,} | {a['frames_delivered']} / {a['frames_sent']} | "
            f"{f(a['detect_us']['p50'], 0)} | {f(a['enforce_us']['p50'], 0)} | {a['leaked_after_enforce']} | "
            f"{g.get('released_tainted', 0)} / {g.get('blocked_tainted', 0)} | {ck} |")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--compare", action="store_true", help="reuse existing summary.json files")
    ap.add_argument("--calib", default="", help="calibration run directory (direct A0-A1 cable)")
    a = ap.parse_args()
    calib = None
    if a.calib and not os.path.exists(os.path.join(a.calib, "rep.pcap")):
        sys.exit(f"{a.calib} is not a completed run (no rep.pcap); pass a finished calib run")
    if a.calib:
        cp = os.path.join(a.calib, "summary.json")
        calib = json.load(open(cp)) if os.path.exists(cp) else analyze(a.calib)
    rows = []
    for pat in a.runs:
        for d in sorted(glob.glob(pat)):
            if not os.path.exists(os.path.join(d, "rep.pcap")):
                continue
            sp = os.path.join(d, "summary.json")
            if a.compare and not a.calib and os.path.exists(sp):
                rows.append(json.load(open(sp)))
            else:
                rows.append(analyze(d, calib))
    print(table(rows))
    if len(rows) == 1 and not a.compare:
        print(json.dumps(rows[0], indent=2))


if __name__ == "__main__":
    main()
