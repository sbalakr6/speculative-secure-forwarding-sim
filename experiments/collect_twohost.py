"""Collect two-server testbed run summaries into one CSV and a per-venue markdown table.

Reads results/twohost/summaries/<campaign>/<phase>/<run>/{summary,config}.json (copied from
server-1; raw captures are not committed). Writes results/twohost/campaign_runs.csv and
results/twohost/CAMPAIGN_20261130.md. All numbers are real hardware measurements.
"""
import glob
import json
import os
import statistics as st

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUM = os.path.join(ROOT, "results", "twohost", "summaries")
OUT = os.path.join(ROOT, "results", "twohost")
VENUES = {"nasdaq": "Nasdaq TotalView-ITCH", "nasdaq_x2": "Nasdaq (2x rate)", "nyse60wm": "NYSE Pillar",
          "cme60wm": "CME MDP 3.0", "iex60wm": "IEX DEEP", "eurex60wm": "Eurex EOBI", "linktap": "Nasdaq (B0 tap)"}


def g(d, *ks):
    for k in ks:
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def rows():
    out = []
    for sp in sorted(glob.glob(os.path.join(SUM, "*", "*", "2*", "summary.json"))):
        d = os.path.dirname(sp)
        camp, phase = d.split(os.sep)[-3], d.split(os.sep)[-2]
        s = json.load(open(sp))
        cfg = json.load(open(os.path.join(d, "config.json"))) if os.path.exists(os.path.join(d, "config.json")) else {}
        k5 = "k5" in cfg.get("rules", "")
        w, h = g(s, "policies", "watermark") or {}, g(s, "policies", "hold_2000us") or {}
        out.append(dict(
            campaign=camp, phase=phase, run=s["run"], mode=s["mode"] + ("-k5" if k5 else ""), speed=s["speed"],
            irq_cpu_a1=cfg.get("irq_cpu_a1", "16"),
            hw50=g(s, "probe", "probe_hw_us", "p50"), hw99=g(s, "probe", "probe_hw_us", "p99"),
            hw999=g(s, "probe", "probe_hw_us", "p99.9"), hwmax=g(s, "probe", "probe_hw_us", "max"),
            fr50=g(s, "benign_latency_us", "p50"), fr99=g(s, "benign_latency_us", "p99"),
            benign_lost=s.get("benign_lost"), a1_rx_missed=g(s, "nic", "A1", "rx_missed_errors") or 0,
            att_deliv=g(s, "attack", "frames_delivered"), det50=g(s, "attack", "detect_us", "p50"),
            enf50=g(s, "attack", "enforce_us", "p50"), leaks=g(s, "attack", "leaked_after_enforce"),
            gate_tainted=w.get("tainted"), wm_blocked=w.get("tainted_blocked"), wm_benign_blocked=w.get("benign_blocked"),
            wm_delay50=g(w, "benign_delay_us", "p50"), wm_delay99=g(w, "benign_delay_us", "p99"),
            wm_delay999=g(w, "benign_delay_us", "p99.9"), hold2_blocked=h.get("tainted_blocked"),
            wm_lag50=g(s, "watermark_lag_us", "lag", "p50"), wm_lag99=g(s, "watermark_lag_us", "lag", "p99"),
            gate_afp_drops=g(s, "gate", "af_packet_drops"), clk_bound_ns=s.get("probe_hw_error_bound_ns_p99"),
        ))
    return pd.DataFrame(out)


def med(x):
    x = [v for v in x if v is not None and v == v]
    return st.median(x) if x else None


def table(df, camp):
    d = df[df.campaign == camp]
    L = ["| Venue | Mode | Runs | Probe HW p50 / p99 (µs) | Benign lost | Detect p50 (µs) | Blocked (watermark gate) "
         "| Benign blocked | Benign wait p50 / p99 (µs) | Blocked (2 ms hold) |", "|" + "---|" * 10]
    for ph in VENUES:
        for m in ["baseline", "ssf", "ssf-k5", "inline"]:
            r = d[(d.phase == ph) & (d["mode"] == m)]
            if r.empty:
                continue
            f = lambda v, n=1: "-" if v is None else f"{v:,.{n}f}"
            wm = "-" if r.wm_blocked.isna().all() else f"{int(r.wm_blocked.sum())}/{int(r.gate_tainted.sum())}"
            hb = "-" if m == "baseline" or m == "inline" else f"{int(r.hold2_blocked.sum())}/{int(r.gate_tainted.sum())}"
            L.append(f"| {VENUES[ph]} | {m} | {len(r)} | {f(med(r.hw50), 2)} / {f(med(r.hw99))} | {int(r.benign_lost.sum())} "
                     f"| {f(med(r.det50), 0)} | {wm} | {'-' if wm == '-' else int(r.wm_benign_blocked.sum())} "
                     f"| {'-' if wm == '-' else f(med(r.wm_delay50)) + ' / ' + f(med(r.wm_delay99), 0)} | {hb} |")
    return "\n".join(L)


def main():
    df = rows()
    df.to_csv(os.path.join(OUT, "campaign_runs.csv"), index=False)
    md = ["# Two-server campaigns, 30 Nov 2026 (real hardware)", "",
          "Server-1 replays 60 s of each venue's real capture (Databento samples) with 50 injected attack episodes "
          "(5 frames each) and watermark beacons every 100 µs, through server-2 (the device under test) and back. "
          "Probe latency uses Intel X710 hardware timestamps (PTP-disciplined, p99 error bound about 30 ns). "
          "Values are medians over runs; counts are summed. Every run uses one RX queue (RSS1), one Suricata worker "
          "with TPACKET v2, and a 2 ms reference hold.", "",
          "## Campaign 2 (campaign-20261130T144941Z): A1 RX queue on its own CPU (18) for every venue", "",
          table(df, "campaign-20261130T144941Z"), "",
          "## Campaign 1 (campaign-20261130T043318Z): A1 RX queue shared CPU 16 with A0", "",
          "NYSE lost benign frames here because server-1's A1 receive ring overflowed (rx_missed_errors) during bursts; "
          "server-2 dropped nothing. Campaign 2 fixes this and supersedes these numbers.", "",
          table(df, "campaign-20261130T043318Z"), ""]
    open(os.path.join(OUT, "CAMPAIGN_20261130.md"), "w").write("\n".join(md))
    print(len(df), "runs")


if __name__ == "__main__":
    main()
