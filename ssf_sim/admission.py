"""Risk-gated speculation admission (paper Section 6).

Cost(x=1) = p * h * W_max + (1 - p) * q * C_fp
Cost(x=0) = lambda * Delta
Constraint: sum_f x_f * rho_f <= R - eps, and x_f = 0 for irreversible-effect flows.
Solved greedily by benefit per unit inspection rate (0/1 knapsack heuristic).
"""
import numpy as np


def flow_population(n, rng):
    trust = rng.choice(["trusted", "transient", "unknown"], n, p=[0.6, 0.3, 0.1])
    p_mal = np.where(trust == "trusted", rng.uniform(1e-6, 1e-4, n),
             np.where(trust == "transient", rng.uniform(1e-4, 5e-3, n), rng.uniform(5e-3, 5e-2, n)))
    return dict(
        trust=trust,
        p=p_mal,
        h=rng.lognormal(np.log(50.0), 1.0, n),          # harm units per us of exposure
        W=rng.uniform(300.0, 4_500.0, n),               # W_max from Theorem 1 (us)
        q=rng.uniform(1e-5, 1e-3, n),                   # false-positive prob. over the horizon
        C_fp=rng.lognormal(np.log(2e4), 0.8, n),        # rollback cost of a false positive
        lam=rng.lognormal(np.log(1e4), 1.0, n),         # value of 1 us of latency
        Delta=rng.uniform(1.5, 6.0, n),                 # inline latency penalty (us)
        rho=rng.lognormal(np.log(0.02), 0.8, n),        # inspection rate demand (msgs/us)
        irreversible=rng.random(n) < 0.05,
    )


def costs(F):
    spec = F["p"] * F["h"] * F["W"] + (1 - F["p"]) * F["q"] * F["C_fp"]
    inline = F["lam"] * F["Delta"]
    return spec, inline


def policy(F, name, capacity):
    spec_c, inl_c = costs(F)
    n = F["p"].size
    x = np.zeros(n, bool)
    allowed = ~F["irreversible"]
    if name == "inline_all":
        pass
    elif name == "speculate_all":
        x = allowed.copy()
    elif name == "trusted_only":
        x = allowed & (F["trust"] == "trusted")
    elif name == "risk_gated":
        benefit = inl_c - spec_c
        cand = np.flatnonzero(allowed & (benefit > 0))
        order = cand[np.argsort(-(benefit[cand] / F["rho"][cand]))]
        used = 0.0
        for i in order:
            if used + F["rho"][i] <= capacity:
                x[i] = True
                used += F["rho"][i]
    else:
        raise ValueError(name)
    load = F["rho"][x].sum()
    total = np.where(x, spec_c, inl_c).sum()
    return dict(policy=name, total_cost=total, n_spec=int(x.sum()), spec_load=load,
                capacity=capacity, bound_holds=bool(load <= capacity),
                expected_harm=float((F["p"] * F["h"] * F["W"])[x].sum()))
