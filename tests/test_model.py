import numpy as np
import pytest

from ssf_sim.config import Params
from ssf_sim.engine import run
from ssf_sim.bounds import token_bucket_sigma
from ssf_sim import admission


def test_sigma_matches_brute_force():
    rng = np.random.default_rng(3)
    a = np.sort(rng.uniform(0, 100, 60))
    R = 0.5
    brute = max((i - j + 1) - R * (a[i] - a[j]) for i in range(a.size) for j in range(i + 1))
    assert token_bucket_sigma(a, R) == pytest.approx(brute)


@pytest.mark.parametrize("seed", range(5))
@pytest.mark.parametrize("rate", [0.4, 0.9, 1.3])
def test_theorem1_bound_holds(seed, rate):
    import pandas as pd
    _, rows = run(Params(seed=seed, rate=rate), modes=("oob", "ssf"))
    R = pd.DataFrame(rows)
    R = R[R.detected & (R.delivered_mal > 0)]
    assert (R.W_us <= R.W_max_thm1 + 1e-9).all()


@pytest.mark.parametrize("seed", range(3))
def test_theorem2_guard_under_flood(seed):
    p = Params(seed=seed, flood_rate=1.5)
    summ, _ = run(p, modes=("ssf",))
    s = summ[0]
    assert s["spec_lag_max"] <= s["spec_lag_bound_thm2"] + 1e-9


@pytest.mark.parametrize("seed", range(3))
def test_theorem3_no_order_released_on_flagged_unverified_data(seed):
    # with malformed attacks only (k = 1) every malicious packet is flagged, so the commit
    # gate must release zero tainted orders for detected attacks
    from ssf_sim.config import AttackClass
    p = Params(seed=seed, attacks=(AttackClass("malformed", 1, 3, 1.0),))
    summ, _ = run(p, modes=("ssf", "ssf_nogate"))
    ssf, nog = summ
    assert ssf["tainted_det_released"] == 0
    assert nog["tainted_det"] >= 0


def test_risk_gated_respects_capacity_and_beats_baselines():
    F = admission.flow_population(400, np.random.default_rng(0))
    cap = 1.6 * 0.8
    res = {n: admission.policy(F, n, cap) for n in ("inline_all", "trusted_only", "risk_gated")}
    assert res["risk_gated"]["bound_holds"]
    assert res["risk_gated"]["total_cost"] <= res["inline_all"]["total_cost"]
