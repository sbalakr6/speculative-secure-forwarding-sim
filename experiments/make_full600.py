"""Compare the busiest-60 s replays with the full 600 s replays of the same captures.

Writes results/real/FULL600_RESULTS.md and figures/full600_vs_60s_p99.png.
Metrics are computed with identical code for both windows (they reproduce the 60 s numbers in README.md).
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results", "real")
FIG = os.path.join(ROOT, "figures")
PAIRS = [("CME cash open", "cme_cash_open_60s", "cme_cash_open_600s"),
         ("Nasdaq ITCH", "nasdaq_open_60s", "nasdaq_open_600s"),
         ("NYSE Pillar", "nyse_open_60s", "nyse_open_600s"),
         ("Eurex EOBI", "eurex_eobi_60s", "eurex_eobi_600s"),
         ("IEX DEEP", "iex_deep_60s", "iex_deep_600s")]
FLOOR_US = 0.3 + 1e-6  # SSF forwarding floor (fast_path_us)


def metrics(lab):
    s = pd.read_csv(os.path.join(RES, f"{lab}_summary.csv"))
    ap = os.path.join(RES, f"{lab}_attacks.csv")
    a = pd.read_csv(ap if os.path.exists(ap) else ap + ".gz")
    n = s[s.scenario == "normal"]
    p99 = n.groupby(["gbps", "mode"]).md_p99.mean().unstack()
    fl = p99.index[p99["ssf"] <= FLOOR_US]
    floor = float(fl.min()) if len(fl) else np.nan
    p999 = n.groupby(["gbps", "mode"]).md_p999.mean().unstack()
    fl9 = p999.index[p999["ssf"] <= FLOOR_US]
    floor999 = float(fl9.min()) if len(fl9) else np.nan
    d = a[(a.scenario == "normal") & (a["mode"] == "ssf") & a.detected & (a.delivered_mal > 0)]
    ratio = d.W_us / d.W_max_thm1
    ss = s[s["mode"] == "ssf"]
    thm2 = bool((ss.spec_lag_max <= ss.spec_lag_bound_thm2 + 1e-9).all())
    det = a[(a.scenario == "normal") & a.detected].groupby("mode").delivered_mal.sum()
    gate = n[n["mode"] == "ssf"][["tainted_det", "tainted_det_released"]].sum()
    f = s[(s.scenario == "flood") & (s["mode"] == "ssf")].md_p99_flood / 1e6
    seeds = int(n.seed.nunique())
    return dict(packets=None, episodes=int(len(d)), viol=int((ratio > 1 + 1e-9).sum()),
                max_ratio=float(ratio.max()), thm2=thm2, floor=floor, floor999=floor999,
                inline_at_floor=float(p99.loc[floor, "inline"]) if np.isfinite(floor) else np.nan,
                ssf_det=int(det.get("ssf", 0)), oob_det=int(det.get("oob", 0)), inl_det=int(det.get("inline", 0)),
                tainted=int(gate.tainted_det), stopped=int(gate.tainted_det - gate.tainted_det_released),
                flood_lo=float(f.min()), flood_hi=float(f.max()), seeds=seeds, p99=p99)


def main():
    o = ["# Full 600 s replays vs. busiest 60 s", "",
         "Same captures, same settings (2 seeds, 2 attacks/s, same DPI throughput grid, 1 s flood at 1.5x DPI "
         "capacity mid-capture). Only the replayed window differs: the busiest 60 s versus the whole 600 s file. "
         "Benign timing, sizes and channels are real; attacks, detector, containment, orders and floods are modeled. "
         "Run on the Perplexity Computer cloud sandbox (2 vCPU Intel Xeon @ 2.90 GHz, 7.8 GiB RAM).", "",
         "| Capture | Window | Thm 1 episodes / violations (max W/W_max) | Thm 2 | SSF p99 floor from | SSF p99.9 floor from | Inline p99 at p99 floor (us) "
         "| Detected-attack pkts SSF vs OOB (inline) | SSF fewer than OOB | Gate stopped | SSF p99 during flood (s) |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    M = {}
    for name, l60, l600 in PAIRS:
        for win, lab in (("60 s", l60), ("600 s", l600)):
            if not os.path.exists(os.path.join(RES, f"{lab}_summary.csv")):
                o.append(f"| {name} | {win} | not run | | | | | | | | |"); continue
            m = metrics(lab); M[lab] = m
            o.append(f"| {name} | {win} | {m['episodes']:,} / {m['viol']} ({m['max_ratio']:.3f}) | "
                     f"{'holds' if m['thm2'] else 'VIOLATED'} | {m['floor']:g} Gbps | {m['floor999']:g} Gbps | {m['inline_at_floor']:.1f} | "
                     f"{m['ssf_det']:,} vs {m['oob_det']:,} ({m['inl_det']:,}) | "
                     f"{100 * (1 - m['ssf_det'] / m['oob_det']):.0f}% | "
                     f"{m['stopped']:,}/{m['tainted']:,} ({100 * m['stopped'] / max(1, m['tainted']):.0f}%) | "
                     f"{m['flood_lo']:.2f} to {m['flood_hi']:.2f} |")
    o += ["", "SSF floor = lowest swept DPI throughput at which SSF's mean market-data p99 equals the 0.3 us "
          "fast-path latency; the p99.9 floor uses p99.9 instead. Over 600 s the busiest minute is a small share of "
          "packets, so it can move from p99 into p99.9: use the p99.9 floor (or the 60 s result) for sizing. Gate stopped = orders tainted by detected attacks that the commit gate discarded.", ""]
    for name, l60, l600 in PAIRS:
        if l60 in M and l600 in M:
            t = pd.DataFrame({"60 s inline": M[l60]["p99"]["inline"], "600 s inline": M[l600]["p99"]["inline"],
                              "60 s SSF": M[l60]["p99"]["ssf"], "600 s SSF": M[l600]["p99"]["ssf"]})
            o += [f"## {name}: market-data p99 (us) by DPI Gbps", "", "| Gbps | " + " | ".join(t.columns) + " |",
                  "|---|" + "---|" * len(t.columns)]
            o += [f"| {g:g} | " + " | ".join(f"{v:,.2f}" for v in r) + " |" for g, r in t.iterrows()] + [""]
    with open(os.path.join(RES, "FULL600_RESULTS.md"), "w") as fh:
        fh.write("\n".join(o))

    fig, axes = plt.subplots(2, 3, figsize=(16.5, 8.6), squeeze=False)
    for ax, (name, l60, l600) in zip(axes.flat, PAIRS):
        for lab, ls, w in ((l60, "--", "60 s"), (l600, "-", "600 s")):
            if lab not in M:
                continue
            p = M[lab]["p99"]
            mfc = "none" if w == "60 s" else None
            ax.plot(p.index, p["inline"], ls, marker="o", mfc=mfc, color="tab:blue", label=f"Inline DPI, {w}")
            ax.plot(p.index, p["ssf"], ls, marker="s", mfc=mfc, color="tab:red", label=f"SSF, {w}")
        ax.set_xscale("log"); ax.set_yscale("log"); ax.grid(alpha=0.3)
        ax.set_title(name); ax.set_xlabel("DPI throughput (Gbps)"); ax.set_ylabel("Market-data p99 (us)")
        gx = list(M[l600]["p99"].index) if l600 in M else []
        ax.set_xticks(gx); ax.set_xticklabels([f"{v:g}" for v in gx]); ax.minorticks_off(); ax.legend(fontsize=8, handlelength=3)
    axes.flat[5].set_visible(False)
    fig.suptitle("Busiest 60 s (dashed, open markers) vs full 600 s (solid): market-data p99 latency", fontsize=13)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "full600_vs_60s_p99.png"), dpi=150)
    print("\n".join(o[:4 + 2 * len(PAIRS) + 2]))


if __name__ == "__main__":
    main()
