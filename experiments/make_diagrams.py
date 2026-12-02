"""Draw the SSF flow diagram (Figure 1) and the evaluation pipeline diagram (Figure 2).

  python -m experiments.make_diagrams
Writes figures/ssf_flow.png and figures/eval_pipeline.png. Pure matplotlib, no data needed.
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIG = os.environ.get("SSF_FIG_DIR", os.path.join(ROOT, "figures"))
NO_TITLE = os.environ.get("SSF_NO_TITLE") == "1"  # journal figures carry captions, not titles

C = dict(data="#DCEBFA", insp="#FDE9D2", ctrl="#E4F4E1", bad="#F9D9D9", gate="#EDE3F6",
         real="#DCEBFA", model="#FDE9D2", out="#D6EFEF", env="#F2F2F2")
EDGE = "#333333"


def box(ax, x, y, w, h, text, fc, fs=9.5, bold_first=True, diamond=False):
    if diamond:
        ax.add_patch(plt.Polygon([(x, y + h / 2), (x + w / 2, y + h), (x + w, y + h / 2), (x + w / 2, y)],
                                 closed=True, fc=fc, ec=EDGE, lw=1.2))
    else:
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                    fc=fc, ec=EDGE, lw=1.2))
    lines = text.split("\n")
    if bold_first and len(lines) > 1:
        ax.text(x + w / 2, y + h / 2 + 0.11 * (len(lines) - 1), lines[0], ha="center", va="center",
                fontsize=fs, fontweight="bold")
        ax.text(x + w / 2, y + h / 2 - 0.11, "\n".join(lines[1:]), ha="center", va="center",
                fontsize=fs - 1.3, linespacing=1.25)
    else:
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
                fontweight="bold" if bold_first else "normal")
    return dict(l=(x, y + h / 2), r=(x + w, y + h / 2), t=(x + w / 2, y + h), b=(x + w / 2, y + h / 2 - h / 2))


def arrow(ax, p, q, label=None, ls="-", color=EDGE, lpos=0.5, loff=(0.0, 0.08), conn="arc3", fs=8.5):
    ax.annotate("", xy=q, xytext=p, arrowprops=dict(arrowstyle="-|>", color=color, lw=1.3, ls=ls,
                                                     shrinkA=2, shrinkB=2, connectionstyle=conn))
    if label:
        mx = p[0] + (q[0] - p[0]) * lpos + loff[0]
        my = p[1] + (q[1] - p[1]) * lpos + loff[1]
        ax.text(mx, my, label, ha="center", va="center", fontsize=fs, color=color,
                bbox=dict(fc="white", ec="none", pad=0.6))


def ssf_flow():
    fig, ax = plt.subplots(figsize=(13, 9.2))
    ax.set_xlim(0, 13); ax.set_ylim(0, 9.4); ax.axis("off")
    if not NO_TITLE: ax.text(6.5, 9.15, "Figure 1. Speculative Secure Forwarding: packet, verdict and order flow",
            ha="center", fontsize=13, fontweight="bold")

    a = box(ax, 4.9, 8.05, 3.2, 0.7, "Market-data packet arrives\nchannel j, sequence s", C["data"])
    b = box(ax, 4.9, 6.85, 3.2, 0.8, "Classifier / admission\nspeculation decision x_f (Sec. 6)", C["ctrl"])
    g = box(ax, 5.15, 5.35, 2.7, 1.1, "Backlog guard\nworkload <= Theta ?\n(Theorem 2)", C["ctrl"], fs=9)
    inl = box(ax, 0.3, 5.35, 3.2, 1.1, "Inline DPI\nverify, then forward\n(adds inspection delay)", C["insp"])
    fp = box(ax, 4.9, 3.85, 3.2, 1.0, "Speculative fast path\nforward now, stamp seq,\nmirror copy to inspection", C["data"])
    cons = box(ax, 4.9, 2.35, 3.2, 0.95, "Consumer / strategy\nreads data up to seq r_j,\nbuilds an order", C["data"])
    gate = box(ax, 4.9, 0.75, 3.2, 1.05, "Egress commit gate\nrelease only if c_j >= r_j\nfor every channel read", C["gate"])
    ven = box(ax, 0.3, 0.8, 3.2, 0.95, "Venue / order gateway\norder sent", "#D6EFEF")
    ins = box(ax, 9.4, 3.85, 3.3, 1.0, "Inspection pipeline (off-path)\nDPI / ML verdicts per packet\nand per flow (AODPI engine)", C["insp"])
    wm = box(ax, 9.4, 2.35, 3.3, 0.95, "Commit watermark c_j\nhighest seq with all\npackets verified clean", C["gate"])
    cont = box(ax, 9.4, 5.55, 3.3, 1.5, "Containment ladder\n(a) drop rule   (b) kill session\n(c) mass-cancel orders\n(d) quarantine source\n(e) invalidate state, resync", C["bad"], fs=9)
    w = box(ax, 9.4, 7.65, 3.3, 0.85, "Exposure window W_f\nbounded by W_max (Theorem 1)", C["bad"])
    hold = box(ax, 9.4, 0.75, 3.3, 1.05, "Hold order\nuntil watermark advances,\nor cancel if tainted", C["gate"])

    arrow(ax, a["b"], b["t"])
    arrow(ax, b["b"], g["t"], "x_f = speculate", lpos=0.45, loff=(0.95, 0.0))
    arrow(ax, b["l"], (1.9, 6.45), "x_f = inline", conn="angle,angleA=180,angleB=90", lpos=0.5, loff=(-0.2, 0.75))
    arrow(ax, g["l"], inl["r"], "no: fall back", lpos=0.5, loff=(0.0, 0.16))
    arrow(ax, g["b"], fp["t"], "yes", lpos=0.5, loff=(0.3, 0.0))
    arrow(ax, inl["b"], cons["l"], conn="angle,angleA=-90,angleB=180")
    ax.text(2.05, 3.9, "clean packets\nafter verification", ha="left", va="center", fontsize=8.5)
    arrow(ax, fp["b"], cons["t"], "deliver now", lpos=0.5, loff=(0.55, 0.0))
    arrow(ax, fp["r"], ins["l"], "mirror copy", lpos=0.5, loff=(0.0, 0.17))
    arrow(ax, cons["b"], gate["t"], "order + read seq r_j", lpos=0.5, loff=(0.95, 0.0))
    arrow(ax, gate["l"], ven["r"], "yes: release", lpos=0.5, loff=(0.0, 0.17))
    arrow(ax, gate["r"], hold["l"], "no", lpos=0.5, loff=(0.0, 0.17))
    arrow(ax, ins["b"], wm["t"], "clean", lpos=0.5, loff=(0.35, 0.0))
    arrow(ax, wm["l"], gate["r"], None, ls="--", conn="arc3,rad=-0.25")
    ax.text(8.95, 2.15, "c_j", fontsize=8.5, ha="center", bbox=dict(fc="white", ec="none", pad=0.5))
    arrow(ax, ins["t"], cont["b"], "abort verdict", lpos=0.5, loff=(0.6, 0.0), color="#B22222")
    arrow(ax, cont["t"], w["b"], "contain at T_enf, compensate at T_cmp", lpos=0.5, loff=(0.0, 0.0), color="#B22222", fs=8)
    arrow(ax, cont["l"], (8.15, 4.6), "(a) drop rule\non fast path", ls="--", color="#B22222", lpos=0.55, loff=(-0.1, 0.35), conn="arc3,rad=0.3")
    arrow(ax, hold["t"], wm["b"], None, ls=":")
    ax.text(11.5, 2.0, "re-check", fontsize=8, ha="left")

    items = [(C["data"], "data path"), (C["insp"], "inspection"), (C["ctrl"], "control / admission"),
             (C["gate"], "commit gate"), (C["bad"], "containment / exposure"), ("#D6EFEF", "external effect")]
    for i, (fc, lab) in enumerate(items):
        x = 0.3 + i * 2.15 + (0.35 if i == 5 else 0)
        ax.add_patch(FancyBboxPatch((x, 0.12), 0.32, 0.22, boxstyle="round,pad=0.01", fc=fc, ec=EDGE, lw=0.8))
        ax.text(x + 0.42, 0.23, lab, va="center", fontsize=8.5)
    fig.savefig(os.path.join(FIG, "ssf_flow.png"), dpi=170, bbox_inches="tight")
    fig.savefig(os.path.join(FIG, "ssf_flow.pdf"), bbox_inches="tight")
    plt.close(fig)


def eval_pipeline():
    fig, ax = plt.subplots(figsize=(13, 8.4))
    ax.set_xlim(0, 13); ax.set_ylim(0, 8.6); ax.axis("off")
    if not NO_TITLE: ax.text(6.5, 8.35, "Figure 2. Evaluation pipeline: real packet timing in, modeled attacks and defenses",
            ha="center", fontsize=13, fontweight="bold")

    p = box(ax, 0.3, 6.6, 3.4, 1.25, "Databento sample PCAPs\nCME MDP 3.0, Nasdaq ITCH,\nNYSE Pillar, Eurex EOBI,\nIEX DEEP (6 captures)", C["real"], fs=9.5)
    d = box(ax, 4.6, 6.6, 3.8, 1.25, "Stream decode (pcap_loader.py)\npcap / pcapng, .zst / .gz / stdin\nEthernet, 802.1Q, IPv4, UDP\nfeed sequence field per protocol", C["real"], fs=9.5)
    m = box(ax, 9.3, 6.6, 3.4, 1.25, "Packet metadata (.npz)\ncapture ts (ns), frame length,\nchannel (group:port), seq\nkept outside the repo", C["real"], fs=9.5)
    wsel = box(ax, 9.3, 4.85, 3.4, 1.05, "Window selection\nbusiest 60 s per capture\n(CME Sunday: full 600 s)", C["real"], fs=9.5)

    box(ax, 0.3, 3.0, 8.4, 3.05, "", C["env"])
    ax.text(4.5, 5.78, "Discrete-event simulator (engine.py)", ha="center", fontsize=10.5, fontweight="bold")
    box(ax, 0.5, 4.2, 2.6, 1.3, "Modeled inputs\nattacks (k packets),\nfloods, detector,\nT_enf, T_cmp, orders", C["model"], fs=9)
    box(ax, 3.25, 4.2, 2.6, 1.3, "Inspection service\nbytes x 8 / G\n+ per-packet cost\nG swept 0.05-20 Gbps", C["model"], fs=9)
    box(ax, 6.0, 4.2, 2.5, 1.3, "SSF mechanisms\nguard Theta = 20 us,\ncommit gate,\ncontainment ladder", C["model"], fs=9)
    box(ax, 0.5, 3.15, 8.0, 0.8, "Modes compared\ninline DPI | AODPI (simplified) | out-of-band IDS | SSF | SSF without gate", C["model"], fs=9)

    r = box(ax, 9.3, 3.15, 3.4, 1.1, "Per-run results (CSV)\nlatency percentiles, exposure,\ntaint, lag, flood metrics", C["out"], fs=9.5)
    t = box(ax, 9.3, 1.55, 3.4, 1.1, "Bound checks\nTheorem 1: W_f <= W_max\nTheorem 2: lag <= bound", C["out"], fs=9.5)
    o = box(ax, 5.2, 1.55, 3.5, 1.1, "make_real.py\nREAL_RESULTS.md, Table A/B,\nreal_md_p99_vs_gbps.png", C["out"], fs=9.5)
    box(ax, 0.3, 1.0, 4.5, 1.75, "", C["env"])
    ax.text(2.55, 2.5, "Machine used for the reported runs", ha="center", fontsize=9.5, fontweight="bold")
    ax.text(0.45, 1.75, "Cloud VM (KVM), 2 vCPU\nIntel Xeon @ 2.90 GHz\n(Ice Lake-class, AVX-512)\n7.8 GiB RAM, 20 GB disk",
            ha="left", va="center", fontsize=8.5, linespacing=1.3)
    ax.text(2.45, 1.75, "Ubuntu 26.04, Python 3.14\nNumPy 2.5.4, pandas 3.1.1\nsingle-threaded\nno NIC / FPGA / DPI engine",
            ha="left", va="center", fontsize=8.5, linespacing=1.3)

    arrow(ax, p["r"], d["l"], "stream", loff=(0.0, 0.2))
    arrow(ax, d["r"], m["l"], "metadata\nonly", loff=(0.0, 0.3), fs=8)
    arrow(ax, m["b"], wsel["t"])
    arrow(ax, wsel["l"], (8.7, 5.37), "real\nbenign\narrivals", lpos=0.5, loff=(0.0, -0.55), fs=7.5)
    arrow(ax, (8.7, 3.7), r["l"])
    arrow(ax, r["b"], t["t"])
    arrow(ax, t["l"], o["r"])

    items = [(C["real"], "real exchange data"), (C["model"], "modeled component"), (C["out"], "outputs"),
             (C["env"], "execution environment")]
    for i, (fc, lab) in enumerate(items):
        x = 0.3 + i * 3.1
        ax.add_patch(FancyBboxPatch((x, 0.35), 0.32, 0.22, boxstyle="round,pad=0.01", fc=fc, ec=EDGE, lw=0.8))
        ax.text(x + 0.42, 0.46, lab, va="center", fontsize=9)
    fig.savefig(os.path.join(FIG, "eval_pipeline.png"), dpi=170, bbox_inches="tight")
    fig.savefig(os.path.join(FIG, "eval_pipeline.pdf"), bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    os.makedirs(FIG, exist_ok=True)
    ssf_flow()
    eval_pipeline()
    print("wrote", os.path.join(FIG, "ssf_flow.png"), os.path.join(FIG, "eval_pipeline.png"))
