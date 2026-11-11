"""Replay real CME Globex MDP 3.0 packet timing from Databento sample PCAPs through the simulator.

Benign traffic = real packets (capture timestamp, frame length, multicast channel).
Attacks, flood, detector, containment, and strategy remain modeled (same as synthetic runs).
Inspection service time = frame bytes * 8 / DPI throughput (swept, in Gbps).

Usage:
  python -m experiments.run_real --meta data/glbx-sun-meta.npz --label sunday_open
Meta files are produced by experiments/extract_pcap.py (raw PCAPs are not stored in the repo).
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ssf_sim.config import Params  # noqa: E402
from ssf_sim.engine import run  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results", "real")


def load(meta, start_s=0.0, window_s=None):
    z = np.load(meta)
    t0 = z["ts_ns"][0]
    t = (z["ts_ns"] - t0) / 1_000.0 - start_s * 1e6
    m = t >= 0
    if window_s:
        m &= t < window_s * 1e6
    return t[m], z["length"][m], z["chan"][m], int(t0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--meta", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--start_s", type=float, default=0.0)
    ap.add_argument("--window_s", type=float, default=None)
    ap.add_argument("--gbps", default="0.5,1,2,5,10")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--attacks_per_s", type=float, default=0.5)
    ap.add_argument("--pkt_us", type=float, default=0.0, help="fixed per-packet inspection cost (us)")
    ap.add_argument("--no_flood", action="store_true")
    args = ap.parse_args()
    os.makedirs(RES, exist_ok=True)

    a, ln, ch, t0 = load(args.meta, args.start_s, args.window_s)
    dur = float(np.ceil(a.max() + 1.0))
    n_att = max(8, int(args.attacks_per_s * dur / 1e6))
    print(f"{args.label}: {a.size} packets, {dur/1e6:.1f} s, {int(ch.max())+1} channels, {n_att} attacks")

    S, R = [], []
    for g in [float(x) for x in args.gbps.split(",")]:
        for sd in range(args.seeds):
            p = Params(seed=sd, duration_us=dur, inspect_gbps=g, n_attacks=n_att, inspect_pkt_us=args.pkt_us)
            s, r = run(p, base_arrivals=a, base_lengths=ln, base_channels=ch)
            for x in s + r:
                x.update(capture=args.label, gbps=g, pkt_us=args.pkt_us)
            S += s; R += r
            print(f"  {g} Gbps seed {sd} done", flush=True)
        # flood: 1 s at 1.5x inspection capacity (1000-byte frames), mid-capture
        if args.no_flood:
            continue
        cap_pps_us = 1.0 / (1000 * 8.0 / (g * 1_000.0) + args.pkt_us)
        fs = dur / 2
        for sd in range(args.seeds):
            p = Params(seed=sd, duration_us=dur, inspect_gbps=g, n_attacks=n_att, inspect_pkt_us=args.pkt_us,
                       flood_rate=1.5 * cap_pps_us, flood_window_us=(fs, fs + 1e6))
            s, r = run(p, modes=("inline", "oob", "ssf"), base_arrivals=a, base_lengths=ln, base_channels=ch)
            for x in s + r:
                x.update(capture=args.label, gbps=g, pkt_us=args.pkt_us, scenario="flood")
            S += s; R += r
    ds, dr = pd.DataFrame(S), pd.DataFrame(R)
    ds["scenario"] = ds.get("scenario", pd.Series(index=ds.index, dtype=object)).fillna("normal")
    dr["scenario"] = dr.get("scenario", pd.Series(index=dr.index, dtype=object)).fillna("normal")
    ds.to_csv(os.path.join(RES, f"{args.label}_summary.csv"), index=False)
    dr.to_csv(os.path.join(RES, f"{args.label}_attacks.csv"), index=False)
    print("wrote", RES)


if __name__ == "__main__":
    main()
