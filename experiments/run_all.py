"""Run experiments E1-E6 from the paper outline and write CSVs, figures, and a summary.

Usage:  python -m experiments.run_all [--quick]
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ssf_sim.config import Params  # noqa: E402
from ssf_sim.engine import run  # noqa: E402
from ssf_sim import admission  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results")
FIG = os.path.join(ROOT, "figures")
LABEL = {"none": "No inspection", "inline": "Inline DPI", "aodpi": "AODPI (simplified)",
         "oob": "Out-of-band IDS", "ssf_nogate": "SSF (no gate)", "ssf": "SSF (full)"}
COLOR = {"none": "#9e9e9e", "inline": "#c0392b", "aodpi": "#e67e22", "oob": "#7f8c8d",
         "ssf_nogate": "#5dade2", "ssf": "#1f4e79"}

plt.rcParams.update({"figure.dpi": 140, "font.size": 9, "axes.grid": True, "grid.alpha": 0.3})


def save(fig, name):
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, name), bbox_inches="tight")
    plt.close(fig)


def e1_latency_vs_load(seeds):
    S = []
    for rate in [0.2, 0.4, 0.6, 0.8, 1.0, 1.2, 1.4]:
        for sd in seeds:
            s, _ = run(Params(seed=sd, rate=rate))
            S += s
    df = pd.DataFrame(S)
    df.to_csv(os.path.join(RES, "e1_latency_vs_load.csv"), index=False)
    g = df.groupby(["mode", "util"]).mean(numeric_only=True).reset_index()
    fig, ax = plt.subplots(1, 2, figsize=(9, 3.4))
    for m in ["inline", "aodpi", "oob", "ssf"]:
        d = g[g["mode"] == m]
        ax[0].plot(d.util, d.md_p99, "o-", color=COLOR[m], label=LABEL[m], ms=3)
        ax[1].plot(d.util, d.ord_add_p99, "o-", color=COLOR[m], label=LABEL[m], ms=3)
    ax[0].set(xlabel="Mean load / inspection capacity", ylabel="p99 market-data latency (us)",
              yscale="log", title="Market-data forwarding latency")
    ax[1].set(xlabel="Mean load / inspection capacity", ylabel="p99 added order latency (us)",
              yscale="symlog", title="Order latency added vs. no inspection")
    ax[0].legend(fontsize=7)
    save(fig, "e1_latency_vs_load.png")
    return g


def e2_bound_tightness(seeds):
    R = []
    for sd in seeds:
        _, r = run(Params(seed=sd), modes=("oob", "ssf"))
        R += r
    df = pd.DataFrame(R)
    df.to_csv(os.path.join(RES, "e2_exposure.csv"), index=False)
    d = df[(df["mode"] == "ssf") & df.detected & (df.delivered_mal > 0)].copy()
    d["ratio"] = d.W_us / d.W_max_thm1
    fig, ax = plt.subplots(figsize=(4.6, 3.6))
    for c, col in zip(sorted(d.cls.unique()), ["#1f4e79", "#c0392b", "#27ae60", "#e67e22"]):
        x = d[d.cls == c]
        ax.scatter(x.W_max_thm1, x.W_us, s=10, color=col, label=c, alpha=0.75)
    lim = [d.W_max_thm1.min() * 0.8, d.W_max_thm1.max() * 1.2]
    ax.plot(lim, lim, "k--", lw=1, label="W = W_max")
    ax.set(xscale="log", yscale="log", xlabel="Theorem 1 bound W_max (us)",
           ylabel="Measured exposure W (us)", title="Exposure window vs. bound (SSF)")
    from matplotlib.ticker import FixedLocator, NullFormatter, ScalarFormatter
    ax.xaxis.set_major_locator(FixedLocator([500, 1000, 2000, 5000]))
    ax.xaxis.set_major_formatter(ScalarFormatter())
    ax.xaxis.set_minor_formatter(NullFormatter())
    ax.legend(fontsize=7)
    save(fig, "e2_bound_tightness.png")
    return d


def e3_flooding(seeds):
    S, R = [], []
    for fr in [0.0, 0.5, 1.0, 1.5, 2.0]:
        for sd in seeds:
            s, r = run(Params(seed=sd, flood_rate=fr, n_attacks=40), modes=("inline", "oob", "ssf"))
            S += s; R += r
    for th in [2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 1e9]:
        for sd in seeds:
            s, r = run(Params(seed=sd, flood_rate=1.5, guard_us=th, n_attacks=40), modes=("ssf",))
            for x in s:
                x["sweep"] = "guard"
            for x in r:
                x["sweep"] = "guard"
            S += s; R += r
    ds, dr = pd.DataFrame(S), pd.DataFrame(R)
    ds.to_csv(os.path.join(RES, "e3_flood_summary.csv"), index=False)
    dr.to_csv(os.path.join(RES, "e3_flood_exposure.csv"), index=False)
    if "sweep" not in ds:
        ds["sweep"] = np.nan; dr["sweep"] = np.nan
    base = ds[ds.sweep.isna()]
    rb = dr[dr.sweep.isna()]
    fw = Params().flood_window_us
    in_fl = rb[(rb.t0 >= fw[0]) & (rb.t0 < fw[1]) & rb.detected]
    expo = in_fl.groupby(["mode", "flood_rate"]).agg(W_flagged_max=("W_flagged_us", "max"),
                                                      flagged_delivered=("flagged_delivered", "sum"),
                                                      n_attacks=("attack", "count")).reset_index()
    lag = base.groupby(["mode", "flood_rate"])[["spec_lag_max", "md_p99_flood",
                                                  "degraded_frac_flood"]].mean().reset_index()
    fig, ax = plt.subplots(1, 3, figsize=(11, 3.3))
    for m in ["oob", "ssf"]:
        x = base[base["mode"] == m].groupby("flood_rate").spec_lag_max.max()
        ax[0].plot(x.index, x.values, "o-", color=COLOR[m], label=LABEL[m], ms=3)
    ax[0].axhline(Params().T_pipe_us + Params().guard_us + 1 / Params().R, ls="--", color="k", lw=1,
                  label="Theorem 2 bound")
    ax[0].set(yscale="log", xlabel="Flood rate (msgs/us)", ylabel="max verification lag of\nforwarded packets (us)",
              title="Unverified-forwarding lag")
    ax[0].legend(fontsize=7)
    for m in ["inline", "oob", "ssf"]:
        x = expo[expo["mode"] == m]
        ax[1].plot(x.flood_rate, x.W_flagged_max, "o-", color=COLOR[m], label=LABEL[m], ms=3)
    ax[1].set_yscale("symlog", linthresh=10)
    ax[1].set(xlabel="Flood rate (msgs/us)", ylabel="max exposure of delivered\ndetectable packets (us)",
              title="Exposure of attacks during flood")
    ax[1].legend(fontsize=7)
    for m in ["inline", "oob", "ssf"]:
        x = lag[lag["mode"] == m]
        ax[2].plot(x.flood_rate, x.md_p99_flood, "o-", color=COLOR[m], label=LABEL[m], ms=3)
    ax[2].set(yscale="log", xlabel="Flood rate (msgs/us)", ylabel="p99 market-data latency\nduring flood (us)",
              title="Cost: degraded-mode latency")
    ax[2].legend(fontsize=7)
    save(fig, "e3_flooding.png")
    gs = ds[ds.sweep == "guard"].groupby("guard_us")[["spec_lag_max", "md_p99_flood",
                                                       "degraded_frac_flood"]].agg(["mean", "max"])
    return expo, lag, gs


def e4_commit_gate(seeds):
    S, R = [], []
    for st in [0.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0]:
        for sd in seeds:
            modes = ("ssf_nogate", "ssf") if st == 0.0 else ("ssf",)
            s, r = run(Params(seed=sd, settle_us=st), modes=modes)
            S += s; R += r
    ds, dr = pd.DataFrame(S), pd.DataFrame(R)
    ds.to_csv(os.path.join(RES, "e4_gate_summary.csv"), index=False)
    dr.to_csv(os.path.join(RES, "e4_gate_attacks.csv"), index=False)
    d = dr[dr.detected & (dr.orders_tainted > 0)]
    agg = d.groupby(["mode", "settle_us", "cls"])[["orders_tainted", "orders_tainted_released"]].sum()
    agg["released_frac"] = agg.orders_tainted_released / agg.orders_tainted
    agg = agg.reset_index()
    cost = ds.groupby(["mode", "settle_us"])[["ord_add_p50", "ord_add_p99", "benign_discarded",
                                               "orders", "tainted_det", "tainted_det_released"]].mean().reset_index()
    fig, ax = plt.subplots(1, 2, figsize=(9, 3.4))
    for c, col in zip(["malformed", "poison", "seq_manip", "low_slow"], ["#1f4e79", "#c0392b", "#27ae60", "#e67e22"]):
        x = agg[(agg["mode"] == "ssf") & (agg.cls == c)]
        ax[0].plot(x.settle_us, 100 * x.released_frac, "o-", color=col, label=c, ms=3)
        ng = agg[(agg["mode"] == "ssf_nogate") & (agg.cls == c)]
        if len(ng):
            ax[0].scatter([-4], [100 * ng.released_frac.iloc[0]], marker="x", color=col)
    ax[0].set(xlabel="Commit-gate settle delay delta (us)   [x = no gate]",
              ylabel="Tainted orders released (%)", title="Tainted orders reaching the venue")
    ax[0].legend(fontsize=7)
    x = cost[cost["mode"] == "ssf"]
    ax[1].plot(x.settle_us, x.ord_add_p50, "o-", color="#1f4e79", label="p50 added", ms=3)
    ax[1].plot(x.settle_us, x.ord_add_p99, "s--", color="#1f4e79", label="p99 added", ms=3)
    ax[1].set(xlabel="Commit-gate settle delay delta (us)", ylabel="Added order latency (us)",
              title="Cost of the commit gate")
    ax[1].legend(fontsize=7)
    save(fig, "e4_commit_gate.png")
    return agg, cost


def e5_prop1(seeds):
    S = []
    for C in [0.0, 0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 6.0, 8.0]:
        for sd in seeds:
            s, _ = run(Params(seed=sd, rate=0.4, compute_us=(C, C)), modes=("inline", "ssf"))
            for x in s:
                x["C"] = C
            S += s
    df = pd.DataFrame(S)
    df.to_csv(os.path.join(RES, "e5_prop1.csv"), index=False)
    g = df.groupby(["mode", "C"])[["ord_add_mean", "gate_meas_mean", "gate_pred_mean"]].mean().reset_index()
    fig, ax = plt.subplots(figsize=(4.8, 3.4))
    i = g[g["mode"] == "inline"]
    sx = g[g["mode"] == "ssf"]
    ax.plot(i.C, i.ord_add_mean, "o-", color=COLOR["inline"], label="Inline DPI (measured)", ms=3)
    ax.plot(sx.C, sx.gate_meas_mean, "o-", color=COLOR["ssf"], label="SSF gate (measured)", ms=3)
    ax.plot(sx.C, sx.gate_pred_mean, "k--", lw=1, label="Prop. 1: E[max(0, V - C)]")
    ax.set(xlabel="Strategy compute time C (us)", ylabel="Mean added order latency (us)",
           title="Inspection hidden behind computation")
    ax.legend(fontsize=7)
    save(fig, "e5_prop1.png")
    return g


def e6_admission(n_pop=20):
    rows = []
    for sd in range(n_pop):
        F = admission.flow_population(400, np.random.default_rng(1000 + sd))
        demand = F["rho"].sum()
        for frac in [0.25, 0.5, 0.75, 1.0]:
            cap = frac * demand
            for pol in ["inline_all", "trusted_only", "speculate_all", "risk_gated"]:
                r = admission.policy(F, pol, cap)
                r.update(pop=sd, cap_frac=frac)
                rows.append(r)
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(RES, "e6_admission.csv"), index=False)
    base = df[df.policy == "inline_all"].set_index(["pop", "cap_frac"]).total_cost
    df["rel_cost"] = df.apply(lambda r: r.total_cost / base[(r["pop"], r.cap_frac)], axis=1)
    g = df.groupby(["policy", "cap_frac"]).agg(rel_cost=("rel_cost", "mean"),
                                                 bound_holds=("bound_holds", "mean")).reset_index()
    fig, ax = plt.subplots(figsize=(5.2, 3.4))
    w = 0.2
    pols = ["trusted_only", "speculate_all", "risk_gated"]
    cols = ["#e67e22", "#7f8c8d", "#1f4e79"]
    for j, (pol, col) in enumerate(zip(pols, cols)):
        x = g[g.policy == pol]
        bars = ax.bar(np.arange(len(x)) + (j - 1) * w, x.rel_cost, w, color=col, label=pol)
        for b, ok in zip(bars, x.bound_holds):
            if ok < 1:
                b.set_hatch("///")
    ax.set_xticks(range(4), ["25%", "50%", "75%", "100%"])
    ax.set(xlabel="Inspection capacity (% of total flow demand)", ylabel="Expected cost / inline-all",
           title="Speculation admission policies")
    from matplotlib.patches import Patch
    hs = [Patch(color=c, label=p) for p, c in zip(pols, cols)]
    hs.append(Patch(facecolor="white", edgecolor="k", hatch="///", label="capacity exceeded"))
    ax.set_ylim(0, 0.62)
    ax.legend(handles=hs, fontsize=7, loc="upper right", ncol=2)
    save(fig, "e6_admission.png")
    return g


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    args = ap.parse_args()
    os.makedirs(RES, exist_ok=True)
    os.makedirs(FIG, exist_ok=True)
    seeds = range(3) if args.quick else range(10)
    print("E1"); g1 = e1_latency_vs_load(seeds)
    print("E2"); d2 = e2_bound_tightness(seeds)
    print("E3"); e3 = e3_flooding(range(3) if args.quick else range(6))
    print("E4"); a4, c4 = e4_commit_gate(seeds)
    print("E5"); g5 = e5_prop1(range(3) if args.quick else range(5))
    print("E6"); g6 = e6_admission()
    print("done")


if __name__ == "__main__":
    main()
