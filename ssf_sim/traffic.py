"""Synthetic traffic: bursty benign market data, injected attacks, and an optional flood."""
import numpy as np

BENIGN, MALICIOUS, FLOOD = 0, 1, 2


def _mmpp_arrivals(p, rng):
    """Two-state Markov-modulated Poisson process with the configured mean rate."""
    # choose calm rate so the long-run mean equals p.rate
    fb = p.burst_mean_us / (p.burst_mean_us + p.calm_mean_us)
    calm_rate = p.rate / (1 - fb + fb * p.burst_factor)
    burst_rate = calm_rate * p.burst_factor
    t, state, times = 0.0, 0, []
    while t < p.duration_us:
        dur = rng.exponential(p.burst_mean_us if state else p.calm_mean_us)
        end = min(t + dur, p.duration_us)
        lam = burst_rate if state else calm_rate
        n = rng.poisson(lam * (end - t))
        times.append(rng.uniform(t, end, n))
        t, state = end, 1 - state
    return np.sort(np.concatenate(times))


def generate(p, rng, base_arrivals=None, base_lengths=None, base_channels=None):
    """Return a dict of packet arrays sorted by arrival time, plus attack metadata.

    base_arrivals: optional array of benign arrival times (us), e.g. from a Databento
    export via ssf_sim.databento_loader. If omitted, a synthetic MMPP stream is used.
    """
    a = _mmpp_arrivals(p, rng) if base_arrivals is None else None
    if base_arrivals is not None:
        o0 = np.argsort(base_arrivals, kind="stable")
        a = np.asarray(base_arrivals, float)[o0]
    n = a.size
    ch = rng.integers(0, p.n_channels, n) if base_channels is None else np.asarray(base_channels)[o0].astype(int)
    ln = np.full(n, p.default_len, np.int32) if base_lengths is None else np.asarray(base_lengths)[o0].astype(np.int32)
    kind = np.zeros(n, np.int8)
    atk = -np.ones(n, np.int32)
    idx = -np.ones(n, np.int32)

    # attacks: onsets spread over the run (leave room for low-and-slow to finish)
    attacks = []
    margin = max(c.gap_us * c.n_pkts for c in p.attacks) + 1_000
    onsets = np.sort(rng.uniform(1_000, p.duration_us - margin, p.n_attacks))
    nch = int(ch.max()) + 1 if n else p.n_channels
    pa, pch, pkind, patk, pidx = [], [], [], [], []
    for i, t0 in enumerate(onsets):
        c = p.attacks[i % len(p.attacks)]
        times = t0 + np.arange(c.n_pkts) * c.gap_us
        attacks.append(dict(id=i, cls=c.name, k=c.k, gap=c.gap_us, n=c.n_pkts, t0=t0,
                            channel=int(rng.integers(0, nch)),
                            detected=bool(rng.random() < p.detect_prob),
                            aodpi_bypass=bool(rng.random() < p.aodpi_spoof_success)))
        pa.append(times)
        pch.append(np.full(c.n_pkts, attacks[-1]["channel"]))
        pkind.append(np.full(c.n_pkts, MALICIOUS, np.int8))
        patk.append(np.full(c.n_pkts, i, np.int32))
        pidx.append(np.arange(c.n_pkts, dtype=np.int32))

    parts = [(a, ch, kind, atk, idx, ln)]
    if pa:
        na = sum(x.size for x in pa)
        parts.append((np.concatenate(pa), np.concatenate(pch), np.concatenate(pkind),
                      np.concatenate(patk), np.concatenate(pidx), np.full(na, p.attack_len, np.int32)))
    if p.flood_rate > 0:
        t1, t2 = p.flood_window_us
        nf = rng.poisson(p.flood_rate * (t2 - t1))
        fa = rng.uniform(t1, t2, nf)
        parts.append((fa, np.zeros(nf, int), np.full(nf, FLOOD, np.int8),
                      -np.ones(nf, np.int32), -np.ones(nf, np.int32), np.full(nf, p.flood_len, np.int32)))

    a, ch, kind, atk, idx, ln = (np.concatenate(x) for x in zip(*parts))
    o = np.argsort(a, kind="stable")
    return dict(a=a[o], ch=ch[o], kind=kind[o], atk=atk[o], idx=idx[o], length=ln[o]), attacks
