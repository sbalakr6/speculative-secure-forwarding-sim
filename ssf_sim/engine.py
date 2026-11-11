"""Discrete-event engine for Speculative Secure Forwarding (SSF) and baselines.

Modes
-----
none        : no inspection (latency reference only)
inline      : every packet inspected before forwarding (inline DPI / IPS)
aodpi       : simplified selective inspection; trusted flows bypass, others inline
oob         : forward everything, inspect a mirror copy, contain on verdict (IDS + auto-block)
ssf_nogate  : SSF with backlog guard but without the egress commit gate
ssf         : full SSF (speculative forwarding + backlog guard + commit gate)

The inspection pipeline is a FIFO rate-latency server: service time 1/R per packet plus
a fixed pipeline latency T. Speculative and inline packets share the same pipeline.
"""
import numpy as np

from .traffic import BENIGN, MALICIOUS, FLOOD, generate
from . import bounds

MODES = ("none", "inline", "aodpi", "oob", "ssf_nogate", "ssf")
INF = np.inf


def draw_common(p, n, rng):
    """Per-packet random draws shared across modes (common random numbers)."""
    return dict(
        u_fp=rng.random(n),
        u_ord=rng.random(n),
        C=rng.uniform(*p.compute_us, n),
        T_enf=rng.uniform(*p.T_enf_us, n),
        T_cmp=rng.uniform(*p.T_cmp_us, n),
    )


def _pipeline(a, inspected, theta, svc, T):
    """FIFO Lindley recursion with an optional backlog guard.

    A packet is forwarded speculatively if the workload it finds is below theta.
    Returns (verify_time, speculative_flag) for every packet (NaN / False if not inspected).
    """
    n = a.size
    verify = np.full(n, np.nan)
    spec = np.zeros(n, bool)
    last = -INF
    ids = np.flatnonzero(inspected)
    av = a[ids]
    sv = svc[ids]
    dep = np.empty(ids.size)
    sp = np.empty(ids.size, bool)
    for j in range(ids.size):
        t = av[j]
        w = last - t
        if w < 0.0:
            w = 0.0
        sp[j] = w < theta
        last = (t if t > last else last) + sv[j]
        dep[j] = last
    verify[ids] = dep + T
    spec[ids] = sp
    return verify, spec


def _in_intervals(x, starts, ends):
    """For each x, return (covered, earliest end among covering intervals)."""
    cov = np.zeros(x.size, bool)
    first_end = np.full(x.size, INF)
    for s0, e0 in zip(starts, ends):
        m = (x >= s0) & (x < e0)
        cov |= m
        first_end[m] = np.minimum(first_end[m], e0)
    return cov, first_end


def simulate(p, mode, pk, attacks, rd):
    a, kind, atk, idx = pk["a"], pk["kind"], pk["atk"], pk["idx"]
    n = a.size
    f0 = p.fast_path_us
    if p.inspect_gbps > 0:
        svc = pk["length"].astype(float) * 8.0 / (p.inspect_gbps * 1_000.0) + p.inspect_pkt_us
    else:
        svc = np.full(n, 1.0 / p.R)
    s_max = float(svc.max()) if n else 0.0
    mal = kind == MALICIOUS

    # ---------------- which packets enter the inspection pipeline ----------------
    if mode == "none":
        inspected = np.zeros(n, bool)
    elif mode == "aodpi":
        bypass_atk = np.array([at["aodpi_bypass"] for at in attacks], bool)
        trusted = (kind == BENIGN) | (mal & bypass_atk[np.maximum(atk, 0)])
        inspected = ~trusted
    else:
        inspected = np.ones(n, bool)

    theta = {"inline": -1.0, "aodpi": -1.0, "oob": INF,
             "ssf_nogate": p.guard_us, "ssf": p.guard_us}.get(mode, -1.0)
    verify, spec = _pipeline(a, inspected, theta, svc, p.T_pipe_us)
    inline_path = inspected & ~spec
    bypass = ~inspected

    # ---------------- verdicts ----------------
    n_atk = len(attacks)
    # packet positions of each attack, ascending (replaces O(n) masks per attack; identical results)
    _am = np.flatnonzero(atk >= 0)
    _am = _am[np.argsort(atk[_am], kind="stable")]
    _cut = np.searchsorted(atk[_am], np.arange(n_atk + 1))
    grp = [_am[_cut[i]:_cut[i + 1]] for i in range(n_atk)]

    def kth_of(i, k):
        g = grp[i]
        return g[np.flatnonzero(idx[g] == k - 1)[0]]

    enforce = np.full(n_atk, INF)
    verdict = np.full(n_atk, INF)
    contain = np.full(n_atk, INF)
    detected = np.zeros(n_atk, bool)
    for at in attacks:
        i = at["id"]
        kth = kth_of(i, at["k"])
        if at["detected"] and inspected[kth]:
            detected[i] = True
            v = verify[kth] + p.T_dec_us
            verdict[i] = v
            enforce[i] = v + rd["T_enf"][kth]
            contain[i] = enforce[i] + rd["T_cmp"][kth]
    k_arr = np.array([at["k"] for at in attacks])
    a_atk = np.maximum(atk, 0)
    flagged_mal = mal & detected[a_atk] & (idx >= k_arr[a_atk] - 1) & inspected
    fp = inspected & (kind == BENIGN) & (rd["u_fp"] < p.fp_prob)

    # ---------------- delivery ----------------
    d = np.full(n, np.nan)
    d[bypass] = a[bypass] + f0 + (p.aodpi_classify_us if mode == "aodpi" else 0.0)
    if mode == "none":
        d[:] = a + f0
    d[spec] = a[spec] + f0
    d[inline_path] = verify[inline_path] + f0
    # inline: flagged packets (malicious or false positive) are dropped
    drop = inline_path & (flagged_mal | fp)
    # ingress drop after enforcement (all modes that can contain)
    drop |= mal & (a >= enforce[a_atk])
    d[drop] = np.nan
    delivered = ~np.isnan(d)

    # ---------------- per-attack exposure ----------------
    # FIFO delay bound D_q from the measured work envelope (rate 1 us of work per us)
    sigma = bounds.work_sigma(a[inspected], svc[inspected]) if inspected.any() else 0.0
    rows = []
    t_first = np.full(n_atk, INF)
    for at in attacks:
        i = at["id"]
        g = grp[i]
        gm = g[delivered[g]]
        nd = int(gm.size)
        if nd:
            t_first[i] = d[gm].min()
        c = contain[i]
        censored = not np.isfinite(c)
        W = 0.0 if nd == 0 else ((p.duration_us if censored else c) - at["t0"])
        kth = kth_of(i, at["k"])
        mf = gm[flagged_mal[gm]]
        n_fd = int(mf.size)
        W_fd = 0.0 if n_fd == 0 else float(((p.duration_us if censored else c) - d[mf]).max())
        rows.append(dict(mode=mode, seed=p.seed, rate=p.rate, flood_rate=p.flood_rate, guard_us=p.guard_us, settle_us=p.settle_us, attack=i, t0=at["t0"], cls=at["cls"], k=at["k"], detected=bool(detected[i]),
                         delivered_mal=nd, W_us=W, censored=censored and nd > 0,
                         kth_spec=bool(spec[kth]),
                         flagged_delivered=n_fd, W_flagged_us=W_fd,
                         W_max_thm1=bounds.theorem1_wmax(p, at["k"], at["gap"], sigma),
                         W_budget_thm2=bounds.theorem2_wbudget(p, at["k"], at["gap"], s_max)))

    # ---------------- orders ----------------
    consumed = delivered & (kind != FLOOD)
    gen = consumed & (rd["u_ord"] < p.order_prob)
    oi = np.flatnonzero(gen)
    od = d[oi]
    created = od + rd["C"][oi]
    ref = a[oi] + f0 + rd["C"][oi]

    tstarts = t_first[np.isfinite(t_first)]
    tends = np.where(np.isfinite(contain), contain, INF)[np.isfinite(t_first)]
    tainted, _ = _in_intervals(od, tstarts, tends)
    # earliest verdict among attacks whose taint window covers each order
    taint_verdict = np.full(od.size, INF)
    _os = np.argsort(od, kind="stable")
    _ods = od[_os]
    for i in np.flatnonzero(np.isfinite(t_first)):
        lo = np.searchsorted(_ods, t_first[i], side="left")
        hi = np.searchsorted(_ods, contain[i], side="left")
        if hi > lo:
            sel = _os[lo:hi]
            taint_verdict[sel] = np.minimum(taint_verdict[sel], verdict[i])

    release = created.copy()
    discarded = np.zeros(oi.size, bool)
    if mode == "ssf":
        # commit watermark over all channels (conservative dependency rule)
        ci = np.flatnonzero(consumed)
        order_by_d = ci[np.argsort(d[ci], kind="stable")]
        vt = verify[order_by_d].copy()
        vt[np.isnan(vt)] = -INF                       # bypass packets need no verification
        vt[flagged_mal[order_by_d] | fp[order_by_d]] = -INF  # handled by hold intervals
        pref = np.maximum.accumulate(vt)
        dsorted = d[order_by_d]
        pos = np.searchsorted(dsorted, od, side="right") - 1
        commit = pref[pos] + p.settle_us
        release = np.maximum(created, commit)
        # hold intervals: from delivery of a flagged packet until its containment completes
        hs, he = [], []
        fm = np.flatnonzero(flagged_mal & delivered)
        for j in fm:
            hs.append(d[j]); he.append(contain[atk[j]])
        for j in np.flatnonzero(fp & delivered):
            hs.append(d[j]); he.append(verify[j] + p.T_dec_us + rd["T_enf"][j] + rd["T_cmp"][j])
        held, _ = _in_intervals(od, np.array(hs), np.array(he))
        discarded = held | (tainted & (release >= taint_verdict))

    released = ~discarded
    clean = released & ~tainted
    # taint attributable to detected attacks only (undetected attacks taint until end of run)
    det_f = np.isfinite(t_first) & detected
    tainted_det, _ = _in_intervals(od, t_first[det_f], contain[det_f])
    _rel_cum = np.concatenate(([0], np.cumsum(released[_os])))
    for row in rows:
        i = row["attack"]
        if np.isfinite(t_first[i]):
            e_i = contain[i] if np.isfinite(contain[i]) else INF
            lo = np.searchsorted(_ods, t_first[i], side="left")
            hi = max(lo, np.searchsorted(_ods, e_i, side="left"))
            row["orders_tainted"] = int(hi - lo)
            row["orders_tainted_released"] = int(_rel_cum[hi] - _rel_cum[lo])
        else:
            row["orders_tainted"] = 0
            row["orders_tainted_released"] = 0
    added = release[clean] - ref[clean]
    gate_meas = release[clean] - created[clean]
    vo = verify[oi][clean]
    gate_pred = np.maximum(0.0, np.where(np.isnan(vo), -INF, vo) + p.settle_us - created[clean]) if mode == "ssf" else np.zeros(clean.sum())

    # ---------------- summary ----------------
    ben = (kind == BENIGN) & delivered
    md_lat = d[ben] - a[ben]
    spec_lag = verify[spec] - a[spec]
    fw = p.flood_window_us
    in_flood = (a >= fw[0]) & (a < fw[1])
    ben_flood = ben & in_flood
    summ = dict(
        mode=mode, rate=p.rate, R=p.R, util=p.rate / p.R, seed=p.seed, guard_us=p.guard_us,
        settle_us=p.settle_us, flood_rate=p.flood_rate,
        md_p50=np.percentile(md_lat, 50), md_p99=np.percentile(md_lat, 99),
        md_p999=np.percentile(md_lat, 99.9), md_mean=md_lat.mean(),
        md_p99_flood=np.percentile(d[ben_flood] - a[ben_flood], 99) if ben_flood.any() else np.nan,
        ord_add_p50=np.percentile(added, 50) if added.size else np.nan,
        ord_add_p99=np.percentile(added, 99) if added.size else np.nan,
        ord_add_mean=added.mean() if added.size else np.nan,
        gate_meas_mean=gate_meas.mean() if gate_meas.size else np.nan,
        gate_pred_mean=gate_pred.mean() if gate_pred.size else np.nan,
        orders=int(oi.size), tainted=int(tainted.sum()),
        tainted_released=int((tainted & released).sum()),
        tainted_det=int(tainted_det.sum()),
        tainted_det_released=int((tainted_det & released).sum()),
        benign_discarded=int((discarded & ~tainted).sum()),
        mal_delivered=int((mal & delivered).sum()),
        fp_events=int(fp.sum()),
        spec_frac=float(spec[inspected].mean()) if inspected.any() else 0.0,
        degraded_frac_flood=float((~spec[inspected & in_flood]).mean()) if (inspected & in_flood).any() else 0.0,
        spec_lag_max=float(spec_lag.max()) if spec_lag.size else np.nan,
        spec_lag_bound_thm2=bounds.theorem2_spec_lag_bound(p, s_max) if mode.startswith("ssf") else np.nan,
        insp_util=float(svc[inspected].sum() / p.duration_us) if inspected.any() else 0.0,
        sigma=sigma,
    )
    return summ, rows


def run(p, modes=MODES, base_arrivals=None, base_lengths=None, base_channels=None):
    """Generate one traffic realization and run every mode on it (common random numbers)."""
    rng = np.random.default_rng(p.seed)
    pk, attacks = generate(p, rng, base_arrivals, base_lengths, base_channels)
    rd = draw_common(p, pk["a"].size, rng)
    out_s, out_r = [], []
    for m in modes:
        s, r = simulate(p, m, pk, attacks, rd)
        out_s.append(s); out_r.extend(r)
    return out_s, out_r
