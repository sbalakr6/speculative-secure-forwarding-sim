"""Build results/RESULTS.md from the CSVs written by run_all.py."""
import os
import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results")
L = {"inline": "Inline DPI", "aodpi": "AODPI (simplified)", "oob": "Out-of-band IDS",
     "ssf_nogate": "SSF (no gate)", "ssf": "SSF (full)", "none": "No inspection"}


def md(df, fmt="{:.2f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        out.append("| " + " | ".join(fmt.format(v) if isinstance(v, (float, np.floating)) else str(v) for v in r) + " |")
    return "\n".join(out)


def main():
    o = ["# Simulation Results", "",
         "All numbers come from the synthetic simulator in this repository (no live or recorded "
         "market data). Times are in microseconds. Regenerate with "
         "`python -m experiments.run_all && python -m experiments.make_results`.", ""]

    e1 = pd.read_csv(os.path.join(RES, "e1_latency_vs_load.csv"))
    g = e1[e1["mode"].isin(["inline", "aodpi", "oob", "ssf"])].groupby(["util", "mode"]).mean(numeric_only=True).reset_index()
    t = g[["util", "mode", "md_p50", "md_p99", "md_p999", "ord_add_p99", "spec_frac"]].copy()
    t["mode"] = t["mode"].map(L)
    t.columns = ["load/capacity", "mode", "MD p50", "MD p99", "MD p99.9", "order added p99", "speculative share"]
    o += ["## E1. Latency vs. load (10 seeds)", "", md(t), "",
          "SSF matches out-of-band forwarding latency until bursts exceed inspection capacity. Past "
          "that point the backlog guard sends traffic inline, so SSF degrades to inline-DPI latency "
          "instead of growing its exposure.", ""]

    e2 = pd.read_csv(os.path.join(RES, "e2_exposure.csv"))
    d = e2[(e2["mode"] == "ssf") & e2.detected & (e2.delivered_mal > 0)].copy()
    d["ratio"] = d.W_us / d.W_max_thm1
    t = d.groupby("cls").agg(n=("ratio", "size"), mean_W=("W_us", "mean"), max_W=("W_us", "max"),
                             bound=("W_max_thm1", "max"), mean_ratio=("ratio", "mean"),
                             max_ratio=("ratio", "max")).reset_index()
    o += ["## E2. Theorem 1 bound tightness (SSF, 10 seeds)", "", md(t, "{:.3f}"), "",
          f"Violations: **{int((d.ratio > 1).sum())} of {len(d)}** detected attacks exceeded the bound.", ""]

    s3 = pd.read_csv(os.path.join(RES, "e3_flood_summary.csv"))
    r3 = pd.read_csv(os.path.join(RES, "e3_flood_exposure.csv"))
    s3b = s3[s3.get("sweep").isna()] if "sweep" in s3 else s3
    r3b = r3[r3.get("sweep").isna()] if "sweep" in r3 else r3
    fw = (20_000.0, 40_000.0)
    rf = r3b[(r3b.t0 >= fw[0]) & (r3b.t0 < fw[1]) & r3b.detected]
    a = rf.groupby(["flood_rate", "mode"]).agg(flagged_delivered=("flagged_delivered", "sum"),
                                                 max_exposure=("W_flagged_us", "max")).reset_index()
    b = s3b.groupby(["flood_rate", "mode"]).agg(max_unverified_lag=("spec_lag_max", "max"),
                                                 md_p99_flood=("md_p99_flood", "mean"),
                                                 degraded=("degraded_frac_flood", "mean")).reset_index()
    t = a.merge(b, on=["flood_rate", "mode"])
    t["mode"] = t["mode"].map(L)
    o += ["## E3. Inspection-flooding attack (6 seeds, flood 20-40 ms)", "", md(t), "",
          "`flagged_delivered` counts detectable attack packets that were forwarded before the verdict. "
          "The Theorem 2 lag bound is T + Theta + 1/R = 22.125 us.", ""]

    s4 = pd.read_csv(os.path.join(RES, "e4_gate_summary.csv"))
    r4 = pd.read_csv(os.path.join(RES, "e4_gate_attacks.csv"))
    dd = r4[r4.detected & (r4.orders_tainted > 0)]
    agg = dd.groupby(["mode", "settle_us", "cls"])[["orders_tainted", "orders_tainted_released"]].sum().reset_index()
    agg["pct_released"] = 100 * agg.orders_tainted_released / agg.orders_tainted
    piv = agg.pivot_table(index=["mode", "settle_us"], columns="cls", values="pct_released").reset_index()
    cost = s4.groupby(["mode", "settle_us"])[["ord_add_p50", "ord_add_p99", "benign_discarded"]].mean().reset_index()
    t = piv.merge(cost, on=["mode", "settle_us"])
    t["mode"] = t["mode"].map(L)
    o += ["## E4. Commit gate: tainted orders released (%) and cost (10 seeds)", "", md(t), "",
          "The gate blocks orders built on data that has not been verified. It cannot block orders "
          "built on packets that individually look clean and are only recognised as an attack later "
          "(low-and-slow, k = 20 over ~3.8 ms). A settle delay closes that gap only when it covers "
          "the attack's evidence time.", ""]

    e5 = pd.read_csv(os.path.join(RES, "e5_prop1.csv"))
    g5 = e5.groupby(["C", "mode"]).ord_add_mean.mean().unstack().reset_index()
    p5 = e5[e5["mode"] == "ssf"].groupby("C").gate_pred_mean.mean().reset_index(drop=True)
    g5["prop1_pred"] = p5
    g5.columns = ["C (us)", "inline added", "SSF added", "Prop. 1 prediction"]
    o += ["## E5. Proposition 1: gate latency vs. strategy compute time (load 0.25)", "", md(g5, "{:.3f}"), ""]

    e6 = pd.read_csv(os.path.join(RES, "e6_admission.csv"))
    base = e6[e6.policy == "inline_all"].set_index(["pop", "cap_frac"]).total_cost
    e6["rel_cost"] = [r.total_cost / base[(r.pop, r.cap_frac)] for r in e6.itertuples()]
    t = e6.groupby(["cap_frac", "policy"]).agg(rel_cost=("rel_cost", "mean"),
                                                 capacity_ok=("bound_holds", "mean")).reset_index()
    o += ["## E6. Admission policies (20 synthetic flow populations x 400 flows)", "", md(t, "{:.3f}"), "",
          "`rel_cost` is expected cost relative to inline-all. `capacity_ok` is the fraction of "
          "populations where the speculative load fit inside inspection capacity (required for "
          "Theorem 1).", ""]
    open(os.path.join(RES, "RESULTS.md"), "w").write("\n".join(o))
    print("wrote results/RESULTS.md")


if __name__ == "__main__":
    main()
