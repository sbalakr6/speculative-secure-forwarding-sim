"""Build results/real/REAL_RESULTS.md and figures/real_*.png from run_real.py CSVs."""
import glob
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results", "real")
FIG = os.path.join(ROOT, "figures")
L = {"inline": "Inline DPI", "aodpi": "AODPI (simplified)", "oob": "Out-of-band IDS",
     "ssf_nogate": "SSF (no gate)", "ssf": "SSF (full)", "none": "No inspection"}


def md(df, fmt="{:.2f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        out.append("| " + " | ".join(fmt.format(v) if isinstance(v, (float, np.floating)) else str(v) for v in r) + " |")
    return "\n".join(out)


def main():
    o = ["# Real CME Packet-Timing Replay Results", "",
         "Benign traffic is replayed from Databento sample PCAPs of CME Globex MDP 3.0 multicast "
         "(capture timestamps, frame sizes, and multicast channels are real). Attacks, the detector, "
         "containment, order generation, the AODPI baseline, and floods are modeled exactly as in the "
         "synthetic runs. Inspection service time = frame bytes x 8 / DPI throughput, swept in Gbps. "
         "Times are in microseconds. Means over 3 seeds (seeds vary only the modeled parts).", ""]
    labels = sorted(os.path.basename(f)[:-12] for f in glob.glob(os.path.join(RES, "*_summary.csv")))
    fig, axes = plt.subplots(1, len(labels), figsize=(6 * len(labels), 4.2), squeeze=False)
    for ax, lab in zip(axes[0], labels):
        s = pd.read_csv(os.path.join(RES, f"{lab}_summary.csv"))
        a = pd.read_csv(os.path.join(RES, f"{lab}_attacks.csv"))
        n = s[s.scenario == "normal"]
        g = n.groupby(["gbps", "mode"]).mean(numeric_only=True).reset_index()
        t = g[g["mode"].isin(["inline", "aodpi", "oob", "ssf"])][
            ["gbps", "mode", "insp_util", "md_p50", "md_p99", "md_p999", "ord_add_p99", "spec_frac"]].copy()
        t["mode"] = t["mode"].map(L)
        t.columns = ["DPI Gbps", "mode", "mean DPI util", "MD p50", "MD p99", "MD p99.9", "order added p99",
                     "speculative share"]
        o += [f"## {lab}", "", "### Market-data latency vs. DPI throughput", "", md(t, "{:.3f}"), ""]

        # Theorem 1
        d = a[(a.scenario == "normal") & (a["mode"] == "ssf") & a.detected & (a.delivered_mal > 0)].copy()
        d["ratio"] = d.W_us / d.W_max_thm1
        viol = int((d.ratio > 1 + 1e-9).sum())
        o += ["### Theorem 1 (exposure window) check", "",
              f"SSF, detected attacks with at least one delivered malicious packet: n = {len(d)}, "
              f"violations = {viol}, max W/W_max = {d.ratio.max():.3f}, mean = {d.ratio.mean():.3f}.", ""]
        t1 = d.groupby("gbps").agg(n=("ratio", "size"), max_W=("W_us", "max"), max_bound=("W_max_thm1", "max"),
                                   max_ratio=("ratio", "max")).reset_index()
        o += [md(t1), ""]

        # Theorem 2
        ss = s[s["mode"] == "ssf"].groupby(["scenario", "gbps"]).agg(
            lag_max=("spec_lag_max", "max"), bound=("spec_lag_bound_thm2", "min"),
            spec_frac=("spec_frac", "mean")).reset_index()
        ss["holds"] = ss.lag_max <= ss.bound + 1e-9
        o += ["### Theorem 2 (verification-lag) check", "", md(ss, "{:.3f}"), ""]

        # Flood
        f = s[s.scenario == "flood"].groupby(["gbps", "mode"]).agg(
            mal_delivered=("mal_delivered", "mean"), md_p99=("md_p99", "mean"),
            md_p99_flood=("md_p99_flood", "mean"), degraded=("degraded_frac_flood", "mean")).reset_index()
        f["mode"] = f["mode"].map(L)
        o += ["### Flood (1 s at 1.5x DPI capacity, mid-capture)", "", md(f, "{:.2f}"), ""]

        # Gate
        gg = n[n["mode"].isin(["ssf_nogate", "ssf"])].groupby(["mode"]).agg(
            tainted_det=("tainted_det", "sum"), released=("tainted_det_released", "sum")).reset_index()
        gg["mode"] = gg["mode"].map(L)
        o += ["### Commit gate (orders tainted by detected attacks, all Gbps and seeds)", "", md(gg, "{:.0f}"), ""]

        for m in ["inline", "aodpi", "oob", "ssf"]:
            x = g[g["mode"] == m]
            ax.plot(x.gbps, x.md_p99, marker="o", label=L[m])
        ax.set_xscale("log"); ax.set_yscale("log")
        ax.set_xticks(sorted(g.gbps.unique())); ax.set_xticklabels([f"{v:g}" for v in sorted(g.gbps.unique())])
        ax.set_xlabel("DPI throughput (Gbps)"); ax.set_ylabel("Market-data p99 added latency (us)")
        ax.set_title(lab.replace("_", " ")); ax.grid(alpha=0.3); ax.legend(fontsize=8)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "real_md_p99_vs_gbps.png"), dpi=150)
    with open(os.path.join(RES, "REAL_RESULTS.md"), "w") as fh:
        fh.write("\n".join(o))
    print("wrote", os.path.join(RES, "REAL_RESULTS.md"))


if __name__ == "__main__":
    main()
