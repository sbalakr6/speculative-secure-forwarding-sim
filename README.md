# Speculative Secure Forwarding (SSF) Simulator

A discrete-event simulator for **Speculative Secure Forwarding**: forward market-data packets immediately, inspect a copy off the critical path, and contain and compensate when a flow is found to be malicious. It accompanies the paper draft *"Speculative Secure Forwarding: Bounded-Exposure Packet Inspection with Commit-Gated Egress for Low-Latency Market-Data Networks"* and checks its formal model numerically.

> **Scope and honesty note.** Every result in this repository comes from a **synthetic simulation**. No live or recorded exchange or Databento traffic was used, and no hardware was measured. Traffic is a bursty Markov-modulated Poisson process, and attacks, detector accuracy, and containment times are modeled parameters (see `ssf_sim/config.py`). The AODPI baseline is a **simplified model** (trusted flows bypass inspection; spoofed attacks are classified as trusted with probability 0.5), not a reproduction of the published system. Treat these numbers as evidence that the model is internally consistent, not as testbed results. A loader for real Databento timestamps is included for the next step.

## What is modeled

| Component | Model |
|---|---|
| Market-data traffic | 8 channels, two-state MMPP (calm / 2x burst), default 600k msg/s |
| Inspection pipeline | FIFO rate-latency server: capacity R = 1.6 msg/us, pipeline latency T = 1.5 us |
| Detection | Flow-level verdict at the k-th malicious packet, detection probability 0.97, false-positive probability 2e-6 per packet |
| Containment | T_dec = 0.5 us, T_enf ~ U[2, 5] us (drop rule), T_cmp ~ U[50, 500] us (session kill / cancel / resync) |
| Strategy | Each consumed message triggers an order with probability 0.02, compute time C ~ U[1, 6] us |
| Attacks | `malformed` (k=1), `poison` (k=3), `seq_manip` (k=5), `low_slow` (k=20, 200 us gaps) |
| Flood | Extra traffic at a configurable rate between 20 and 40 ms |

**Modes compared**

- `inline`: inline DPI
- `aodpi`: selective inline, simplified
- `oob`: out-of-band IDS with automated blocking
- `ssf_nogate`: SSF without the commit gate
- `ssf`: full SSF, with the backlog guard (Theta = 20 us) and the commit gate

All modes run on the same traffic realization (common random numbers).

## Formal results checked

| Paper result | Check | Outcome |
|---|---|---|
| Theorem 1: exposure W <= W_max = tau + T + sigma/R + T_dec + T_enf + T_cmp (sigma from the measured token-bucket envelope) | E2, `tests/test_model.py` | 0 violations in 231 detected attacks; max W / W_max = 0.998 |
| Theorem 2: backlog guard bounds unverified forwarding at T + Theta + 1/R | E3, tests | Max lag 22.12 us vs. 22.125 us bound at every flood rate; out-of-band IDS reached 12.8 ms |
| Theorem 3: no order leaves on unverified or flagged data | E4, tests | 0% of tainted orders released for k = 1 attacks (100% without the gate) |
| Proposition 1: gate cost = E[max(0, V - C)] | E5 | Measured matches predicted; ~0 added latency once C >= 2.5 us (inline adds 2.25 us) |
| Section 6: risk-gated admission | E6 | 0.061-0.29x the cost of inline-all while always fitting capacity |

## Headline findings (synthetic)

1. **Latency.** Below the burst-saturation point, SSF forwards market data at fast-path latency (0.30 us p99) versus 3.1–12.2 us p99 for inline DPI.
2. **Flooding.** At flood rate 1.5 msg/us, out-of-band IDS forwarded 475 detectable attack packets that stayed unverified for up to 6.6 ms. SSF forwarded none, because the guard moved traffic inline. The price is inline-level latency during the flood, which turns a security failure into a performance degradation.
3. **Commit gate.** The gate blocks 100% of tainted orders for single-packet attacks and 95–99.5% for poisoning and sequence manipulation. A settle delay of 20–50 us removes the rest.
4. **Limitation, stated explicitly.** Low-and-slow attacks whose individual packets look clean defeat the gate: about 85% of their tainted orders are still released, because the evidence takes about 3.8 ms to accumulate. This is a detector-horizon problem, not a gate problem, and belongs in the paper's limitations section.
5. **Degradation under bursts.** When bursts exceed inspection capacity (load/capacity >= 0.62 here), the guard sends traffic inline and SSF's tail latency equals inline DPI's. A larger Theta trades exposure for latency.

Full tables: [`results/RESULTS.md`](results/RESULTS.md). Figures: [`figures/`](figures/).

## Quick start

```bash
pip install -r requirements.txt pytest
pytest -q                                  # 23 tests, including the theorem checks
python -m experiments.run_all              # E1-E6, ~30 s, writes results/*.csv and figures/*.png
python -m experiments.make_results         # rebuilds results/RESULTS.md
```

Single run from Python:

```python
from ssf_sim.config import Params
from ssf_sim.engine import run
summary, attacks = run(Params(seed=1, rate=0.8, flood_rate=1.0))
```

## Replaying Databento timestamps

`ssf_sim/databento_loader.py` loads benign arrival times from a Databento CSV export (`ts_recv`), which can then replace the synthetic MMPP stream:

```python
from ssf_sim.databento_loader import load_arrivals
arr = load_arrivals("mbo.csv", window_us=100_000)
run(Params(duration_us=100_000), base_arrivals=arr)
```

No Databento data is included. Check your Databento license before publishing traces or statistics derived from it.

## Repository layout

```
ssf_sim/
  config.py            parameters (all times in microseconds)
  traffic.py           MMPP market data, attack injection, flood
  engine.py            pipeline, guard, containment, commit gate, metrics
  bounds.py            token-bucket sigma, Theorem 1 and 2 bounds
  admission.py         risk-gated admission (knapsack heuristic)
  databento_loader.py  optional real-timestamp replay
experiments/
  run_all.py           E1-E6
  make_results.py      results/RESULTS.md
tests/test_model.py    bound and gate property tests
results/, figures/     generated outputs
```

## Known simplifications

- Inline and speculative packets share one FIFO inspection pipeline, with no priority classes.
- Containment and compensation times are drawn from fixed ranges; venue cancel semantics are not modeled.
- The commit gate uses the conservative all-channel watermark rule from the paper (no per-strategy dependency tracking).
- Undetected attacks (3%) are not contained, and the exposure bound is reported only for detected attacks.
- The E6 flow populations and cost parameters are synthetic.

## Author

Suresh Kumar Balakrishnan
