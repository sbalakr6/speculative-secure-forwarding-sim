"""Campaign figure for the JNCA manuscript (real two-server hardware, 30 Nov 2026, campaign 2).

(a) probe one-way latency (X710 hardware timestamps) by venue and mode;
(b) benign-order wait under the watermark gate vs the fixed 2 ms hold;
(c) tainted orders blocked: watermark gate vs 2 ms hold, single-frame and 5-frame signatures.
Reads results/twohost/campaign_runs.csv (run experiments/collect_twohost.py first).
"""
import os

import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV = os.path.join(ROOT, "results", "twohost", "campaign_runs.csv")
OUT = os.environ.get("SSF_FIG_DIR", os.path.join(ROOT, "paper", "jnca", "figures"))
CAMP = "campaign-20261130T144941Z"
V = [("nasdaq", "Nasdaq"), ("nyse60wm", "NYSE"), ("cme60wm", "CME"), ("iex60wm", "IEX"), ("eurex60wm", "Eurex"),
     ("nasdaq_x2", "Nasdaq\n2x")]


def main():
    d = pd.read_csv(CSV)
    d = d[d.campaign == CAMP]
    fig, ax = plt.subplots(1, 3, figsize=(11, 4.4), gridspec_kw={"width_ratios": [1.5, 1, 1.15]})
    # (a)
    a = ax[0]
    modes = [("baseline", "Baseline", "#4C72B0"), ("ssf", "SSF", "#55A868"), ("inline", "Inline IDS", "#C44E52")]
    w = 0.26
    for j, (m, lab, c) in enumerate(modes):
        for i, (ph, _) in enumerate(V):
            r = d[(d.phase == ph) & (d["mode"] == m)]
            if r.empty:
                continue
            x = i + (j - 1) * w
            a.bar(x, r.hw50.median(), w * 0.95, color=c, label=lab if i == 0 else None)
            a.plot([x - w * 0.4, x + w * 0.4], [r.hw99.median()] * 2, color="k", lw=1.6,
                   label="p99" if (i == 0 and j == 0) else None)
            a.plot([x, x], [r.hw50.median(), r.hw99.median()], color="k", lw=0.6, alpha=.6)
    a.set_yscale("log"); a.set_ylim(4, 120)
    a.set_xticks(range(len(V))); a.set_xticklabels([n for _, n in V], fontsize=8)
    a.set_ylabel("Probe one-way latency (µs, log)\nbars p50, black ticks p99")
    a.set_title("(a) Probe latency, X710 hardware timestamps", fontsize=9)
    a.legend(fontsize=7, loc="upper left", ncol=2); a.grid(axis="y", alpha=.3, which="both")
    # (b)
    b = ax[1]
    for i, (ph, _) in enumerate(V):
        r = d[(d.phase == ph) & (d["mode"] == "ssf")]
        b.bar(i - 0.18, r.wm_delay50.median(), 0.34, color="#8172B2", label="Watermark gate p50" if i == 0 else None)
        b.bar(i + 0.18, r.wm_delay99.median(), 0.34, color="#CCB974", label="Watermark gate p99" if i == 0 else None)
    b.axhline(2000, color="#C44E52", ls="--", lw=1.2, label="Fixed 2 ms hold (all orders)")
    b.set_yscale("log"); b.set_ylim(20, 150000)
    b.set_xticks(range(len(V))); b.set_xticklabels([n for _, n in V], fontsize=8, rotation=30)
    b.set_ylabel("Benign order wait at commit gate (µs, log)")
    b.set_title("(b) Benign-order wait, single-frame signature", fontsize=9)
    b.legend(fontsize=7, loc="upper left"); b.grid(axis="y", alpha=.3, which="both")
    # (c)
    c = ax[2]
    series = [("ssf", "wm_blocked", "Watermark, 1-frame", "#8172B2"), ("ssf", "hold2_blocked", "2 ms hold, 1-frame", "#C44E52"),
              ("ssf-k5", "wm_blocked", "Watermark, 5-frame", "#B8A9E0"), ("ssf-k5", "hold2_blocked", "2 ms hold, 5-frame", "#E8A0A0")]
    vv = V[:5]
    for j, (m, col, lab, colr) in enumerate(series):
        for i, (ph, _) in enumerate(vv):
            r = d[(d.phase == ph) & (d["mode"] == m)]
            if r.empty:
                continue
            p = 100 * r[col].sum() / r.gate_tainted.sum()
            c.bar(i + (j - 1.5) * 0.2, p, 0.19, color=colr, label=lab if i == 0 else None)
    c.set_ylim(0, 132); c.set_yticks(range(0, 101, 20)); c.set_xticks(range(len(vv))); c.set_xticklabels([n for _, n in vv], fontsize=8)
    c.set_ylabel("Tainted orders blocked (%)")
    c.set_title("(c) Tainted orders blocked at the commit gate", fontsize=9)
    c.legend(fontsize=7, loc="upper center", ncol=2); c.grid(axis="y", alpha=.3)
    fig.tight_layout()
    os.makedirs(OUT, exist_ok=True)
    p = os.path.join(OUT, "testbed_campaign.png")
    fig.savefig(p, dpi=200)
    fig.savefig(p[:-4] + ".pdf")  # vector copy for journal submission
    print("wrote", p)


if __name__ == "__main__":
    main()
