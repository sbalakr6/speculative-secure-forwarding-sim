# Speculative Secure Forwarding (SSF) Simulator

A discrete-event simulator for **Speculative Secure Forwarding**: forward market-data packets immediately, inspect a copy off the critical path, and contain and compensate when a flow is found to be malicious. It accompanies the paper draft *"Speculative Secure Forwarding: Bounded-Exposure Packet Inspection with Commit-Gated Egress for Low-Latency Market-Data Networks"* and checks its formal model numerically.

> **Scope and honesty note.** Every result in this repository comes from a **synthetic simulation**. No live or recorded exchange or Databento traffic was used, and no hardware was measured. Traffic is a bursty Markov-modulated Poisson process, and attacks, detector accuracy, and containment times are modeled parameters (see `ssf_sim/config.py`). The AODPI baseline is a **simplified model** (trusted flows bypass inspection; spoofed attacks are classified as trusted with probability 0.5), not a reproduction of the published system. Treat these numbers as evidence that the model is internally consistent, not as testbed results. A separate replay of **real CME packet timing** from Databento sample PCAPs is described below; only the benign traffic in that replay is real.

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

## Real CME packet-timing replay

`experiments/run_real.py` replays benign traffic from three Databento sample PCAPs: two of CME Globex MDP 3.0 (A/B-deduplicated multicast, captured at Databento's DC3/Aurora site) and one of Nasdaq TotalView-ITCH 5.0 over MoldUDP64 (A feed, captured at NY4). All are listed on [Databento's PCAP samples page](https://databento.com/pcaps#samples):

| Capture | File | Packets | Channels | Mean rate | Peak 1 ms rate |
|---|---|---|---|---|---|
| Sunday open, 2023-07-16 22:00 UTC, 600 s | `dc3-glbx-ab-dedup-20230716T220000.pcap.zst` | 1,815,978 | 72 | 3,027 pps, 15.6 Mbps | 494 pkts, 2.48 Gbps |
| US cash open, 2023-07-17 13:30 UTC, first 60 s | `dc3-glbx-ab-dedup-20230717T133000.pcap.zst` | 3,992,145 | 69 | 66,536 pps, 356 Mbps | 647 pkts, 3.27 Gbps |
| Nasdaq open, 2023-08-22 13:30 UTC, first 60 s | `ny4-xnas-tvitch-a-20230822T133000.pcap.zst` | 2,348,266 | 1 | 39,138 pps, 43.8 Mbps | 350 pkts, 0.57 Gbps |

The full Nasdaq file holds 15,777,210 packets over 600 s on a single multicast group (mean frame 107 B, against 643 to 669 B for CME). In every capture the busiest minute is the first one, and that is the window replayed for the two open captures.

What is real and what is modeled:

- **Real:** packet capture timestamps (ns), frame sizes, and multicast channel (group:port) of every benign packet.
- **Modeled (same as the synthetic runs):** attacks, the detector, containment, order generation, the AODPI baseline, and floods.
- **Inspection service time:** frame bytes x 8 / DPI throughput, swept over 0.5, 1, 2, 5 and 10 Gbps. This is a model, not a measured DPI engine.

Results (full tables in `results/real/REAL_RESULTS.md`, figure `figures/real_md_p99_vs_gbps.png`):

- **Theorem 1 held on real timing:** 0 violations in 4,338 (CME Sunday), 1,113 (CME cash open) and 1,588 (Nasdaq) detected-attack episodes. The maximum W/W_max was 0.999.
- **Theorem 2 held** in every configuration on all three captures, including floods. For example, the lag was 44.88 us against a 44.89 us bound (CME, 0.5 Gbps) and 141.55 us against 142.94 us (Nasdaq, 0.1 Gbps).
- **Latency:** with DPI at 5 Gbps or more, SSF keeps market-data p99 at the 0.3 us forwarding floor, while inline DPI adds 3 to 5 us.
  - At 2 Gbps this also holds on Sunday. On the cash open, the 3.27 Gbps 1 ms bursts trip the guard and SSF falls back to inline, with a p99 of about 97 us.
  - At 1 Gbps or less, the real bursts exceed capacity and SSF degrades to inline latency (ms to hundreds of ms). This is a sizing result: real CME microbursts need DPI rated for the 1 ms peak, not the mean.
  - Nasdaq ITCH has lower peaks, so SSF reaches the 0.3 us floor from 1 Gbps upward, where inline DPI adds 14 us p99 (3 us at 10 Gbps). At 0.5 Gbps and below, the guard falls back to inline.
- **Exposure vs. out-of-band IDS:** when the IDS keeps up (DPI utilization of 7% or less), SSF and out-of-band exposure are nearly identical. Benefits appear only under load:
  - On the cash open, detected-attack packets delivered were 9,639 for SSF vs 11,061 for out-of-band (inline: 7,230).
  - In the 0.5 Gbps cash-open flood they were 860 vs 1,508.
  - On Nasdaq: 13,550 for SSF vs 15,319 for out-of-band (inline: 9,989). In the 0.1 Gbps flood: 822 vs 1,487.
- **Commit gate (weaker than in the synthetic runs):** the gate stopped 24% (CME Sunday), 26% (CME cash open) and 24% (Nasdaq) of orders tainted by detected attacks.
  - Most taint comes from attack packets that arrived before detection. Each of those packets inspected clean on its own, so the commit watermark legitimately passed them.
  - The gate only helps when the detecting verdict arrives before the order would be sent. Closing this gap needs a settle delay sized to the attack's detection horizon, or flow-level rollback, not per-packet watermarks.
- **Per-packet cost sensitivity:** adding an assumed 0.5 us per-packet inspection cost (about 2 Mpps) did not change Nasdaq results at 1 to 10 Gbps. It raised CME cash-open p99 at 2 Gbps from 97 to 305 us. Both theorems still held (`--pkt_us 0.5`).
- **Flood behavior is a limitation:** a 1 s flood at 1.5x DPI capacity sends SSF fully inline (the guard's design). Benign market data then queues behind the flood exactly as with inline DPI on all three captures (p99 during the flood 0.47 to 1.8 s). A real deployment needs excess-load shedding or rate limiting before the DPI. The model does not include this yet.

Reproduce (PCAPs and metadata are not stored in this repo):

```bash
pip install -r requirements.txt
curl -o data/glbx-sun.pcap.zst https://sample-pcaps-dl.databento.com/glbx-all/20230716/dc3-glbx-ab-dedup-20230716T220000.pcap.zst
python -m experiments.extract_pcap data/glbx-sun.pcap.zst data/glbx-sun-meta.npz
python -m experiments.run_real --meta data/glbx-sun-meta.npz --label cme_sunday_open
# cash open (6.8 GB download): --window_s 60 --seeds 2 --attacks_per_s 2
# Nasdaq: https://sample-pcaps-dl.databento.com/xnas/20230822/ny4-xnas-tvitch-a-20230822T133000.pcap.zst
python -m experiments.extract_pcap data/xnas-open.pcap.zst data/xnas-open-meta.npz moldudp64
python -m experiments.run_real --meta data/xnas-open-meta.npz --label nasdaq_open_60s --window_s 60 --seeds 2 --attacks_per_s 2 --gbps 0.1,0.25,0.5,1,2,5,10
python -m experiments.make_real
```

Licensing: the PCAPs are Databento samples of CME and Nasdaq data. This repository stores only aggregate results, never raw packets or per-packet metadata. Check the [Databento PCAP terms](https://databento.com/pcaps) and CME and Nasdaq redistribution rules before publishing derived traces.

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
