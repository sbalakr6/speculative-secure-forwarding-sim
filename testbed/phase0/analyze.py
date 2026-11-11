"""Analyze one SSF Phase 0 run directory, or compare several.

  python3 analyze.py runs/20261111T200000Z-ssf
  python3 analyze.py --compare runs/*            # markdown table across runs

All latencies are one-way host-clock differences between the replayer egress capture (rep0, -Q out)
and the consumer ingress capture (cons0, -Q in). Both captures use the same kernel clock, so no
clock synchronization is needed, but the timestamps are software timestamps taken in the kernel:
they include veth/tc/Suricata processing on this host, not wire, NIC or switch latency.
"""
import argparse
import collections
import csv
import glob
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcapio import iter_frames  # noqa: E402


def key(fr):
    return hashlib.blake2b(fr, digest_size=8).hexdigest()


def pct(v, q):
    if not v:
        return None
    v = sorted(v)
    i = min(len(v) - 1, max(0, int(round(q / 100 * (len(v) - 1)))))
    return v[i]


def read_drops(path):
    try:
        m = re.search(r"(\d+) packets? dropped by kernel", open(path).read())
        return int(m.group(1)) if m else None
    except OSError:
        return None


def analyze(run):
    cfg = json.load(open(os.path.join(run, "config.json")))
    truth = list(csv.DictReader(open(os.path.join(run, "truth.csv"))))
    akey = {t["key"]: t for t in truth}

    sent = collections.defaultdict(collections.deque)
    n_sent = n_att_sent = 0
    att_sent = collections.defaultdict(list)  # src -> [(ts, key)]
    for ts, fr in iter_frames(os.path.join(run, "rep.pcap")):
        k = key(fr)
        sent[k].append(ts)
        n_sent += 1
        if k in akey:
            n_att_sent += 1
            att_sent[akey[k]["src_ip"]].append(ts)

    lat_us = []
    att_deliv = collections.defaultdict(list)  # src -> [(sent_ts, recv_ts)]
    n_recv = unmatched = 0
    for ts, fr in iter_frames(os.path.join(run, "cons.pcap")):
        n_recv += 1
        k = key(fr)
        q = sent.get(k)
        if not q:
            unmatched += 1
            continue
        s = q.popleft()
        if k in akey:
            att_deliv[akey[k]["src_ip"]].append((s, ts))
        else:
            lat_us.append((ts - s) / 1000)
    n_benign_sent = n_sent - n_att_sent

    ctl = {}
    cpath = os.path.join(run, "controller.jsonl")
    if os.path.exists(cpath):
        for line in open(cpath):
            d = json.loads(line)
            if "src_ip" in d:
                ctl[d["src_ip"]] = d

    eps = []
    for src, sl in att_sent.items():
        first = min(sl)
        dl = att_deliv.get(src, [])
        c = ctl.get(src)
        e = dict(src_ip=src, sent=len(sl), delivered=len(dl))
        e["exposure_us"] = (max(r for _, r in dl) - first) / 1000 if dl else 0.0
        if c:
            e["detect_us"] = (c["t_read_ns"] - first) / 1000
            e["enforce_us"] = (c["t_enforced_ns"] - c["t_read_ns"]) / 1000
            e["ids_to_controller_us"] = (c["t_read_ns"] - c["eve_pkt_ts_ns"]) / 1000
            e["contain_us"] = (c["t_enforced_ns"] - first) / 1000
            e["leaked_after_enforce"] = sum(1 for s, _ in dl if s > c["t_enforced_ns"])
        eps.append(e)

    maxlat = max(lat_us) if lat_us else 0.0
    contained = [e for e in eps if "contain_us" in e]
    bound_viol = sum(1 for e in contained if e["exposure_us"] > e["contain_us"] + maxlat)

    gate = {}
    gpath = os.path.join(run, "gate.json")
    if os.path.exists(gpath):
        g = json.load(open(gpath))
        gate = dict(g["counts"], hold_us=g["hold_us"])

    def stats(vals):
        return {k: (round(f(vals), 3) if vals else None) for k, f in
                [("p50", lambda v: pct(v, 50)), ("p99", lambda v: pct(v, 99)), ("p99.9", lambda v: pct(v, 99.9)),
                 ("max", max), ("mean", lambda v: sum(v) / len(v))]}

    tr = open(os.path.join(run, "tcpreplay.txt")).read() if os.path.exists(os.path.join(run, "tcpreplay.txt")) else ""
    m = re.search(r"Rated: [\d.]+ Bps, ([\d.]+) Mbps, ([\d.]+) pps", tr)
    out = dict(
        run=os.path.basename(run.rstrip("/")), mode=cfg["mode"], speed=cfg["speed"], hold_us=cfg["hold_us"],
        frames_sent=n_sent, frames_received=n_recv, unmatched_received=unmatched,
        benign_sent=n_benign_sent, benign_delivered=len(lat_us), benign_lost=n_benign_sent - len(lat_us),
        benign_latency_us=stats(lat_us),
        replay_rate=dict(mbps=float(m.group(1)), pps=float(m.group(2))) if m else None,
        capture_drops=dict(rep=read_drops(os.path.join(run, "tcpdump_rep.txt")),
                           cons=read_drops(os.path.join(run, "tcpdump_cons.txt"))),
        attack=dict(episodes=len(eps), frames_sent=n_att_sent, frames_delivered=sum(e["delivered"] for e in eps),
                    episodes_detected=len(contained),
                    leaked_after_enforce=sum(e.get("leaked_after_enforce", 0) for e in eps),
                    exposure_us=stats([e["exposure_us"] for e in eps]),
                    detect_us=stats([e["detect_us"] for e in contained]),
                    ids_to_controller_us=stats([e["ids_to_controller_us"] for e in contained]),
                    enforce_us=stats([e["enforce_us"] for e in contained]),
                    bound_violations=bound_viol),
        gate=gate,
    )
    json.dump(out, open(os.path.join(run, "summary.json"), "w"), indent=2)
    with open(os.path.join(run, "episodes.csv"), "w", newline="") as f:
        if eps:
            w = csv.DictWriter(f, fieldnames=sorted({k for e in eps for k in e}))
            w.writeheader()
            w.writerows(eps)
    return out


def fmt(x, nd=1):
    return "-" if x is None else f"{x:,.{nd}f}"


def table(rows):
    h = ("| Run | Mode | Speed | Benign p50 / p99 / p99.9 (us) | Benign lost | Attack frames delivered | "
         "Detect p50 (us) | Enforce p50 (us) | Exposure max (us) | Leaks after enforce | Tainted orders released / blocked |")
    lines = [h, "|" + "---|" * 11]
    for r in rows:
        b, a, g = r["benign_latency_us"], r["attack"], r["gate"]
        lines.append(f"| {r['run']} | {r['mode']} | x{r['speed']} | {fmt(b['p50'])} / {fmt(b['p99'])} / {fmt(b['p99.9'])} | "
                     f"{r['benign_lost']:,} | {a['frames_delivered']} / {a['frames_sent']} | {fmt(a['detect_us']['p50'], 0)} | "
                     f"{fmt(a['enforce_us']['p50'], 0)} | {fmt(a['exposure_us']['max'], 0)} | {a['leaked_after_enforce']} | "
                     f"{g.get('released_tainted', 0)} / {g.get('blocked_tainted', 0)} |")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--compare", action="store_true")
    a = ap.parse_args()
    rows = []
    for r in a.runs:
        for d in sorted(glob.glob(r)):
            if os.path.exists(os.path.join(d, "rep.pcap")):
                rows.append(json.load(open(os.path.join(d, "summary.json"))) if a.compare and
                            os.path.exists(os.path.join(d, "summary.json")) else analyze(d))
    print(table(rows))
    if not a.compare and len(rows) == 1:
        print(json.dumps(rows[0], indent=2))


if __name__ == "__main__":
    main()
