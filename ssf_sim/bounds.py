"""Analytical bounds from the paper's formal model (Theorems 1 and 2)."""
import numpy as np


def token_bucket_sigma(arrivals, R):
    """Smallest burst sigma such that A(s, t] <= sigma + R (t - s) for every interval.

    For packets i >= j: count = i - j + 1 <= sigma + R (a_i - a_j).
    sigma = max_i [ (i - R a_i) - min_{j<=i} (j - 1 - R a_j) ].
    """
    a = np.asarray(arrivals, float)
    if a.size == 0:
        return 0.0
    i = np.arange(1, a.size + 1, dtype=float)
    lhs = i - R * a
    rhs = np.minimum.accumulate((i - 1) - R * a)
    return float(np.max(lhs - rhs))


def theorem1_wmax(p, k, gap, sigma):
    """W_max = tau_bar + T + sigma/R + T_dec + T_enf_max + T_cmp_max."""
    tau_bar = (k - 1) * gap
    return tau_bar + p.T_pipe_us + sigma / p.R + p.T_dec_us + p.T_enf_us[1] + p.T_cmp_us[1]


def theorem2_spec_lag_bound(p):
    """Every speculatively forwarded packet is verified within T + Theta + 1/R of arrival."""
    return p.T_pipe_us + p.guard_us + 1.0 / p.R


def theorem2_wbudget(p, k, gap):
    """Exposure bound for an attack whose k-th packet is forwarded speculatively under the guard."""
    return (k - 1) * gap + theorem2_spec_lag_bound(p) + p.T_dec_us + p.T_enf_us[1] + p.T_cmp_us[1]
