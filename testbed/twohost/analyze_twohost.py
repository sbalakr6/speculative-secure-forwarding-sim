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


HOLDS_US = (0, 250, 500, 1000, 2000)
SETTLE_US = (250, 500, 1000, 2000)


def _dist(v):
    if not v:
        return dict(n=0, p50=None, p99=None, **{"p99.9": None}, max=None)
    return dict(n=len(v), p50=round(p0.pct(v, 50), 1), p99=round(p0.pct(v, 99), 1),
                **{"p99.9": round(p0.pct(v, 99.9), 1)}, max=round(max(v), 1))


def policies(run, warmup_s=0.5):
    """Evaluate commit-gate policies from the times the gate recorded (gate_events.json).

    hold_H      release at creation + H; block if the order's source was invalidated by then.
    watermark   release when a watermark >= dep (the first beacon after the order's read point) has
                arrived; block if the source was invalidated by then. Orders whose watermark never
                arrives are counted as never_cleared (held forever: safe, but a liveness failure).
    hybrid_S    watermark, and also wait until S after the newest flow first seen before the order
                (flows seen in the first warmup_s of the run count as established feed sources).
    Delays are in microseconds from order creation to release.
    """
    path = os.path.join(run, "gate_events.json")
    if not os.path.exists(path):
        return None
    import bisect
    ev = json.load(open(path))
    orders = ev["orders"]
    if not orders:
        return None
    inv = {}
    for src, t in ev["invalidations"]:
        inv.setdefault(src, t)
    wm = sorted(ev["watermarks"], key=lambda x: x[1])
    wm_t, wm_max, m = [], [], 0
    for n, t in wm:
        if n > m:
            m = n
            wm_t.append(t)
            wm_max.append(n)

    def cleared(dep):
        i = bisect.bisect_left(wm_max, dep)
        return wm_t[i] if i < len(wm_t) else None

    t_start = min(ev["first_seen"].values()) if ev["first_seen"] else orders[0][0]
    est = t_start + int(warmup_s * 1e9)
    newflows = sorted(t for t in ev["first_seen"].values() if t > est)
    attack_in_warmup = sum(1 for s_, t in ev["first_seen"].items() if s_.startswith("10.66.") and t <= est)

    def newest_before(c):
        i = bisect.bisect_right(newflows, c)
        return newflows[i - 1] if i else None

    orders = [o for o in orders if o[0] > est or o[2]]
    def evaluate(release_fn):
        r = dict(tainted=0, tainted_blocked=0, tainted_released=0, benign=0, benign_blocked=0, never_cleared=0)
        db, dt = [], []
        for c, src, tainted, dep in orders:
            rel = release_fn(c, dep)
            r["tainted" if tainted else "benign"] += 1
            if rel is None:
                r["never_cleared"] += 1
                continue
            blk = src in inv and inv[src] <= rel
            if tainted:
                r["tainted_blocked" if blk else "tainted_released"] += 1
                dt.append((rel - c) / 1000)
            else:
                r["benign_blocked"] += blk
                db.append((rel - c) / 1000)
        r["benign_delay_us"] = _dist(db)
        r["tainted_delay_us"] = _dist(dt)
        return r

    out = {f"hold_{h}us": evaluate(lambda c, dep, h=h: c + h * 1000) for h in HOLDS_US}
    if wm_t:
        out["watermark"] = evaluate(lambda c, dep: cleared(dep))
        for S in SETTLE_US:
            def hyb(c, dep, S=S):
                w = cleared(dep)
                if w is None:
                    return None
                nf = newest_before(c)
                return max(w, nf + S * 1000) if nf is not None else w
            out[f"hybrid_{S}us"] = evaluate(hyb)
    bs = ev.get("beacons_seen", [])
    out["_info"] = dict(orders=len(orders), watermarks=len(ev["watermarks"]), beacons_seen=len(bs),
                        highest_wm=max(wm_max) if wm_max else 0, highest_beacon=max((b for b, _ in bs), default=0),
                        new_flows_after_warmup=len(newflows), attack_sources_in_warmup=attack_in_warmup,
                        warmup_s=warmup_s)
    return out


def link_tap(run):
    """In-situ link calibration: probes stamped on server-2 B0 (dut/probe_b0.csv, B0 PHC locked to B1).

    link_in  = B0_rx - A0_tx  (inbound cable + A0 TX / B0 RX PHYs)
    rest     = A1_rx - B0_rx  (server-2 forwarding + outbound cable + PHYs)
    dut_est  = rest - median(link_in), assuming the outbound link equals the inbound one (same cable
               type and NIC model). Error: A0/A1 phc2sys, ptp4l A1->B1, phc2sys B1->B0 offsets.
    """
    bp, tp, rp = (os.path.join(run, "dut", "probe_b0.csv"), os.path.join(run, "probe_tx.csv"),
                  os.path.join(run, "probe_rx.csv"))
    if not all(os.path.exists(x) for x in (bp, tp, rp)):
        return None
    tx = {int(r["seq"]): int(r["tx_hw_ns"]) for r in csv.DictReader(open(tp))}
    rx = {}
    for r in csv.DictReader(open(rp)):
        rx.setdefault(int(r["seq"]), int(r["rx_hw_ns"]))
    b0 = {}
    for r in csv.DictReader(open(bp)):
        b0.setdefault(int(r["seq"]), int(r["rx_hw_ns"]))
    li, rest = [], []
    for sq, tb in b0.items():
        if tb and tx.get(sq):
            li.append((tb - tx[sq]) / 1000)
            if rx.get(sq):
                rest.append((rx[sq] - tb) / 1000)
    if not li:
        return dict(b0_probes=len(b0), matched=0)
    med = p0.pct(li, 50)
    return dict(b0_probes=len(b0), matched=len(li), link_in_us=stats(li), b0_to_a1_us=stats(rest),
                dut_est_us=stats([x - med for x in rest]),
                phc2sys_B0=servo_offsets(os.path.join(run, "dut", "phc2sys_B0.out")))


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
    out["policies"] = policies(run)
    out["link_tap"] = link_tap(run)
    try:
        for line in open(os.path.join(run, "controller.jsonl")):
            d = json.loads(line)
            if d.get("summary"):
                lag = [x[1] / 1000 for x in d.get("wm_lag_ns_sample", [])]
                out["watermark_lag_us"] = dict(forwarded=d.get("watermarks_forwarded"), lag=_dist(lag))
    except OSError:
        pass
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
            sp = os.path.join(d, "summary.json")
            # captures may be zstd-compressed after a run; --compare only needs summary.json
            if not os.path.exists(os.path.join(d, "rep.pcap")) and not (a.compare and os.path.exists(sp)):
                continue
            if a.compare and not a.calib and os.path.exists(sp):
                rows.append(json.load(open(sp)))
            else:
                rows.append(analyze(d, calib))
    print(table(rows))
    if len(rows) == 1 and not a.compare:
        print(json.dumps(rows[0], indent=2))


if __name__ == "__main__":
    main()
