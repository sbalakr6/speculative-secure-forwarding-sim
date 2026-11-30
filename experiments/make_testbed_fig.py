"""Testbed figure for the JNCA manuscript: probe latency by mode (a) and the gate-hold sweep (b).

Reads results/twohost/matrix_20261130_runs.csv (real two-server measurements, 30 Nov 2026).
Writes paper/jnca/figures/testbed_results.png (or $SSF_FIG_DIR/testbed_results.png).
"""
import os

import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV = os.path.join(ROOT, "results", "twohost", "matrix_20261130_runs.csv")
OUT = os.environ.get("SSF_FIG_DIR", os.path.join(ROOT, "paper", "jnca", "figures"))


def main():
    d = pd.read_csv(CSV)
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.4), gridspec_kw={"width_ratios": [1.6, 1]})
    modes = [("baseline", 0, "Baseline"), ("ssf-nogate", 0, "SSF\ngate off"),
             ("ssf", 2000, "SSF\n2 ms hold"), ("inline", 0, "Inline\nSuricata")]
    cols = {"hw50": "#4C72B0", "hw99": "#DD8452", "hw999": "#C44E52"}
    lab = {"hw50": "p50", "hw99": "p99", "hw999": "p99.9"}
    x, ticks, tl, centers = 0, [], [], []
    for sp in [1, 2]:
        start = x
        for m, h, name in modes:
            s = d[(d.speed == sp) & (d["mode"] == m) & (d.hold == h)]
            for c, off in zip(["hw50", "hw99", "hw999"], [-0.27, 0, 0.27]):
                v = s[c]
                a1.bar(x + off, v.mean(), 0.25, color=cols[c], label=lab[c] if x == 0 else None,
                       yerr=[[v.mean() - v.min()], [v.max() - v.mean()]], capsize=2, ecolor="#333")
            ticks.append(x); tl.append(name); x += 1
        centers.append((start + x - 1) / 2); x += 0.6
    a1.set_xticks(ticks); a1.set_xticklabels(tl, fontsize=8)
    for c, t in zip(centers, ["1x replay", "2x replay"]):
        a1.text(c, -0.2, t, transform=a1.get_xaxis_transform(), ha="center", fontsize=9, fontweight="bold")
    a1.set_ylabel("One-way latency, X710 HW timestamps (µs)")
    a1.legend(fontsize=8, loc="upper left"); a1.grid(axis="y", alpha=.3)
    a1.set_title("(a) Probe latency, server-1 A0 to A1 (3 runs; bars show min-max)", fontsize=9)
    s1 = d[d.speed == 1]
    hs = [("ssf-nogate", 0), ("ssf", 500), ("ssf", 1000), ("ssf", 2000)]
    pct = [100 * s1[(s1["mode"] == m) & (s1.hold == h)].g_blk_t.sum() / 750 for m, h in hs]
    a2.bar(range(4), pct, color="#55A868")
    for i, p in enumerate(pct):
        a2.text(i, p + 2, f"{p:.1f}%", ha="center", fontsize=8)
    a2.set_xticks(range(4)); a2.set_xticklabels(["0\n(gate off)", "0.5", "1", "2"], fontsize=8)
    a2.set_xlabel("Gate hold (ms)", fontsize=9)
    a2.set_ylabel("Tainted orders blocked (% of 750)"); a2.set_ylim(0, 112); a2.grid(axis="y", alpha=.3)
    a2.set_title("(b) Commit-gate hold sweep, 1x replay", fontsize=9)
    fig.tight_layout(); fig.subplots_adjust(bottom=0.2)
    os.makedirs(OUT, exist_ok=True)
    fig.savefig(os.path.join(OUT, "testbed_results.png"), dpi=200)
    print("wrote", os.path.join(OUT, "testbed_results.png"), [round(p, 1) for p in pct])


if __name__ == "__main__":
    main()
