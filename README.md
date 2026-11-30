# Speculative Secure Forwarding (SSF) Simulator

A discrete-event simulator for **Speculative Secure Forwarding**: forward market-data packets immediately, inspect a copy off the critical path, and contain and compensate when a flow is found to be malicious. It accompanies the paper draft *"Speculative Secure Forwarding: Bounded-Exposure Packet Inspection with Commit-Gated Egress for Low-Latency Market-Data Networks"* and checks its formal model numerically.

> **Scope and honesty note.** The repository has three kinds of results, kept apart. (1) A **synthetic simulation**: traffic is a bursty Markov-modulated Poisson process, and attacks, detector accuracy and containment times are modeled parameters (see `ssf_sim/config.py`); the AODPI baseline is a **simplified model**, not a reproduction of the published system. (2) A **trace-driven simulation** on real exchange packet timing (CME, Nasdaq, NYSE, Eurex, IEX) from Databento sample PCAPs; only the benign traffic is real. (3) **Measurements on a two-server 10GbE testbed** (`testbed/twohost/`, results in `results/twohost/`): real software, real NICs with hardware timestamps and real venue captures, but synthetic attack frames, a Linux software data path, and watermark-gate decisions computed from the gate's live, timestamped events.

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

## Real exchange packet-timing replay

`experiments/run_real.py` replays benign traffic from six Databento sample PCAPs covering five venues, all listed on [Databento's PCAP samples page](https://databento.com/pcaps#samples). The venues and feed formats are:

- **CME Globex MDP 3.0:** A/B-deduplicated, captured at DC3/Aurora.
- **Nasdaq TotalView-ITCH 5.0 over MoldUDP64:** A feed, captured at NY4.
- **NYSE Pillar (XDP):** A feed, captured at NY4.
- **Eurex EOBI:** A feed, captured at FR2/Frankfurt.
- **IEX DEEP 1.0 over IEX-TP v1:** B feed, full trading day, in pcapng format. The file follows IEX's own HIST naming (`20230822_IEXTP1_DEEP1.0.pcap.gz`), so its timestamps may come from IEX's capture rather than Databento's NY4 capture.

| Capture | File | Packets replayed | Channels | Mean rate | Peak 1 ms rate |
|---|---|---|---|---|---|
| CME Sunday open, 2023-07-16 22:00 UTC, 600 s | `dc3-glbx-ab-dedup-20230716T220000.pcap.zst` | 1,815,978 | 72 | 3,027 pps, 15.6 Mbps | 494 pkts, 2.48 Gbps |
| CME US cash open, 2023-07-17 13:30 UTC, first 60 s | `dc3-glbx-ab-dedup-20230717T133000.pcap.zst` | 3,992,145 | 69 | 66,536 pps, 356 Mbps | 647 pkts, 3.27 Gbps |
| Nasdaq open, 2023-08-22 13:30 UTC, first 60 s | `ny4-xnas-tvitch-a-20230822T133000.pcap.zst` | 2,348,266 | 1 | 39,138 pps, 43.8 Mbps | 350 pkts, 0.57 Gbps |
| NYSE open, 2023-08-22 13:30 UTC, first 60 s | `ny4-xnys-pillar-a-20230822T133000.pcap.zst` | 2,948,823 | 37 | 49,147 pps, 270 Mbps | 574 pkts, 1.83 Gbps |
| Eurex, 2025-04-14 14:00 UTC + 177 s, 60 s | `fr2-xeur-eobi-a-20250414T140000.pcap.zst` | 1,808,847 | 156 | 30,147 pps, 237 Mbps | 1,055 pkts, 5.41 Gbps |
| IEX DEEP, 2023-08-22 13:30 UTC + 360 s, 60 s | `20230822_IEXTP1_DEEP1.0.pcap.gz` | 466,952 | 1 | 7,783 pps, 7.2 Mbps | 141 pkts, 0.15 Gbps |

Notes on the captures:

- **Full file sizes:** each file covers 600 s. They hold 33.1M (CME cash open), 15.8M (Nasdaq), 12.5M (NYSE) and 14.5M (Eurex) packets. For each 60 s replay we used the busiest minute.
- **IEX window:** the file was streamed and only 13:30 to 13:40 UTC was kept (3.9M packets; the 3.4 GB download was never stored). The busiest minute is 13:36 to 13:37 UTC, not the open minute (467k against 407k packets). DEEP is an aggregated price-level feed, so it is far lighter than order-by-order feeds such as TotalView-ITCH.
- **Mean frame size:** 107 B for Nasdaq over the full file, 269 B for NYSE (687 B in the open minute), 643 to 669 B for CME, 987 B for Eurex, and 116 B for IEX.
- **Eurex channel mix:** the capture includes EOBI snapshot channels as well as incremental ones, and we replay both as captured.
  - Ports 59000 and 59032 carry snapshot messages (templates 13600 to 13602).
  - Ports 59001 and 59033 carry incremental order-book updates, about 84% of packets.
- **Tokyo is not included:** Databento has no JPX sample. TSE packet captures are sold as JPX FLEX Historical data, and its test data is available only to contracted users ([JPX](https://www.jpx.co.jp/english/markets/paid-info-equities/historical/01.html)).
- **Tokyo Commodity Exchange is not included:** Databento lists an `XTKT.ITCH` dataset in its API reference ([Databento](https://databento.com/docs/api-historical/metadata)), but it offers no public sample capture. JPX's paid J-GATE ITCH Binary Data has no capture timestamps ([JPX spec](https://www.jpx.co.jp/english/markets/paid-info-alternative/j-gate/SpecBinaryE.pdf)). No TOCOM results are reported.

What is real and what is modeled:

- **Real:** packet capture timestamps (ns), frame sizes, and multicast channel (group:port) of every benign packet.
- **Modeled (same as the synthetic runs):** attacks, the detector, containment, order generation, the AODPI baseline, and floods.
- **Inspection service time:** frame bytes x 8 / DPI throughput, swept from 0.1 to 20 Gbps depending on the feed, with an optional fixed per-packet cost. This is a model, not a measured DPI engine.

Results (full tables in `results/real/REAL_RESULTS.md`, figure `figures/real_md_p99_vs_gbps.png`):

| Capture | Thm 1 episodes / violations (max W/W_max) | Thm 2 | SSF reaches 0.3 us p99 from | Inline p99 there | Detected-attack pkts delivered, SSF vs OOB (inline) | Gate stopped |
|---|---|---|---|---|---|---|
| CME Sunday | 4,338 / 0 (0.999) | holds | 2 Gbps | 8.0 us | 38,023 vs 38,147 (27,185) | 24% |
| CME cash open | 1,113 / 0 (0.999) | holds | 5 Gbps | 4.8 us | 9,639 vs 11,061 (7,230) | 26% |
| Nasdaq | 1,588 / 0 (0.997) | holds | 1 Gbps | 14.1 us | 13,550 vs 15,319 (9,989) | 24% |
| NYSE | 1,126 / 0 (0.999) | holds | 2 Gbps | 16.0 us | 9,812 vs 10,734 (7,230) | 28% |
| Eurex | 1,339 / 0 (0.997) | holds | 10 Gbps | 2.9 us | 11,613 vs 12,903 (8,676) | 22% |
| IEX | 1,834 / 0 (0.998) | holds | 1 Gbps | 7.6 us | 15,204 vs 17,877 (11,416) | 25% |

- **Bounds:** Theorems 1 and 2 held on all six captures. That is 11,338 detected-attack episodes with no Theorem 1 violation, and every throughput, with and without a flood, within the Theorem 2 bound.
- **Sizing rule (corrected after the IEX run):** the throughput at which SSF reaches the forwarding floor tracks each feed's peak over about 100 us, not its 1 ms peak and not its mean. The backlog guard trips when queued inspection work exceeds 20 us, so microbursts on the 10 to 100 us scale decide when SSF falls back.
  - IEX shows this clearly: its 1 ms peak is only 0.15 Gbps, but its 100 us peak is 1.02 Gbps, and SSF reaches the floor at 1 Gbps.
  - Across all six captures, the floor lies within 0.65x to 1.3x of the 100 us peak: CME Sunday 2.99 Gbps (floor 2), CME cash open 4.38 (5), Nasdaq 0.77 (1), NYSE 3.09 (2), Eurex 9.94 (10) and IEX 1.02 (1). The sweep is coarse, so this is an empirical fit, not a derived bound.
  - Below that point the guard falls back to inline and SSF has inline latency (tens of us to s).
- **Exposure vs. out-of-band IDS:** SSF delivers 9 to 15% fewer detected-attack packets than out-of-band when inspection is loaded (IEX: 15%). The difference falls to 0.3% when the IDS keeps up (CME Sunday).
- **Commit gate (weaker than in the synthetic runs):** it stopped only 22 to 28% of orders tainted by detected attacks, on every venue (IEX: 158 of 643, 25%).
  - Most taint comes from attack packets that arrived before detection. Each of those packets inspected clean on its own, so the commit watermark legitimately passed them.
  - Closing this gap needs a settle delay sized to the detector's horizon, flow-level verdict watermarks, or compensating cancels.
- **Per-packet cost sensitivity (CME cash open, Nasdaq and IEX):** an assumed 0.5 us per-packet cost (about 2 Mpps) did not change Nasdaq results at 1 to 10 Gbps or move the IEX floor from 1 Gbps (inline p99 at 1 Gbps rose from 7.6 to 22.8 us). It raised CME cash-open p99 at 2 Gbps from 97 to 305 us. Both theorems still held (`--pkt_us 0.5`).
- **Flood behavior is a limitation:** a 1 s flood at 1.5x DPI capacity sends SSF fully inline (the guard's design). Benign market data then queues behind the flood exactly as with inline DPI: p99 during the flood was 0.47 to 1.8 s across all captures (IEX: 0.50 to 0.68 s). A real deployment needs excess-load shedding or rate limiting before the DPI. The model does not include this yet.

Reproduce (PCAPs and metadata are not stored in this repo). Download URLs are `https://sample-pcaps-dl.databento.com/<venue path>/<file>` as listed on the samples page.

```bash
pip install -r requirements.txt
python -m experiments.extract_pcap data/glbx-sun.pcap.zst data/glbx-sun-meta.npz            # mdp3 (default)
python -m experiments.extract_pcap data/xnas-open.pcap.zst data/xnas-open-meta.npz moldudp64
python -m experiments.extract_pcap data/xnys-open.pcap.zst data/xnys-open-meta.npz pillar
python -m experiments.extract_pcap data/xeur-eobi.pcap.zst data/xeur-eobi-meta.npz eobi
python -m experiments.run_real --meta data/glbx-sun-meta.npz --label cme_sunday_open
python -m experiments.run_real --meta data/glbx-open-meta.npz --label cme_cash_open_60s --window_s 60 --seeds 2 --attacks_per_s 2
python -m experiments.run_real --meta data/xnas-open-meta.npz --label nasdaq_open_60s --window_s 60 --seeds 2 --attacks_per_s 2 --gbps 0.1,0.25,0.5,1,2,5,10
python -m experiments.run_real --meta data/xnys-open-meta.npz --label nyse_open_60s --window_s 60 --seeds 2 --attacks_per_s 2
python -m experiments.run_real --meta data/xeur-eobi-meta.npz --label eurex_eobi_60s --start_s 177 --window_s 60 --seeds 2 --attacks_per_s 2 --gbps 0.5,1,2,5,10,20
# IEX DEEP (3.4 GB, pcapng); streamed, keeping 13:30-13:40 UTC only:
# curl -s https://sample-pcaps-dl.databento.com/iexg-deep/20230822/20230822_IEXTP1_DEEP1.0.pcap.gz | \
#   python -c "..." using read_pcap('-.gz', proto='iextp', start_ns=1692711000*10**9, end_ns=1692711600*10**9)
python -m experiments.run_real --meta data/iex-open-meta.npz --label iex_deep_60s --start_s 360 --window_s 60 --seeds 2 --attacks_per_s 2 --gbps 0.05,0.1,0.25,0.5,1,2,5,10
python -m experiments.make_real
```

Licensing: the PCAPs are Databento samples of CME, Nasdaq, NYSE, Eurex and IEX data. IEX historical data is also subject to the [IEX Historical Data Terms of Use](https://iextrading.com/trading/market-data/). This repository stores only aggregate results, never raw packets or per-packet metadata. Check the [Databento PCAP terms](https://databento.com/pcaps) and each venue's redistribution rules before publishing derived traces.

## Flow diagrams

Regenerate with `python -m experiments.make_diagrams` (matplotlib only).

- [`figures/ssf_flow.png`](figures/ssf_flow.png): Figure 1, the packet, verdict and order flow (classifier, backlog guard, speculative fast path, off-path inspection, commit watermark, egress commit gate, containment ladder).
- [`figures/eval_pipeline.png`](figures/eval_pipeline.png): Figure 2, the evaluation pipeline from Databento PCAPs to bound checks, including the machine used.

## Test environment

Every result in this repository was produced by the simulator on a single cloud VM (the Perplexity Computer cloud sandbox), not on dedicated hardware:

- KVM guest, 2 vCPU Intel Xeon Processor @ 2.90 GHz (Ice Lake-class, AVX-512), 7,957 MiB RAM, 20 GB disk
- Ubuntu 26.04.1 LTS, kernel 6.1.155; Python 3.14.8, NumPy 2.5.4, pandas 3.1.1, matplotlib 3.11.2, zstandard 0.25.0
- Single-threaded runs; one 60 s Nasdaq replay (one seed, one throughput, five modes, no flood) takes about 12 s

The simulations used no NIC, FPGA, P4 switch, DPI engine or mini PC; hardware measurements are in the two-server testbed section below. Inspection, enforcement and compensation times are modeled, so the host does not affect the reported latencies.

## Proof-of-concept functional test report

`results/POC_TEST_REPORT.md` packages the results as nine functional test cases (TC-01 to TC-09: feed decoding, Theorems 1 to 3, guard fallback under flood, fast path, containment against out-of-band IDS, admission, determinism). Each has a pass criterion that is checked automatically against the result files. All nine pass on the 11 real-timing runs. The report also states one criterion revised after the first run (TC-05) and two observed design gaps. It is a functional proof of concept on Perplexity cloud resources, not a hardware or performance test.

```bash
python -m experiments.make_poc_report   # needs the per-packet metadata in ../data for TC-09
```

## Full 600 s replays (all five 60 s cases re-run over the whole file)

Each Databento sample file spans 10 minutes ([Databento](https://databento.com/pcaps)). The five captures replayed for their busiest 60 s above were re-run over the full 600 s with identical settings, on the same cloud VM. Tables: [`results/real/FULL600_RESULTS.md`](results/real/FULL600_RESULTS.md). Figure: [`figures/full600_vs_60s_p99.png`](figures/full600_vs_60s_p99.png). Build with `python -m experiments.make_full600`. The 600 s attack CSVs are stored gzipped.

| Capture (600 s) | Thm 1 episodes / violations | Thm 2 | SSF floor p99 / p99.9 | SSF vs OOB detected-attack pkts | Gate stopped |
|---|---|---|---|---|---|
| CME cash open | 11,327 / 0 | holds | 5 / 5 Gbps | 8% fewer | 22% |
| Nasdaq | 16,172 / 0 | holds | 0.5 / 1 Gbps | 10% fewer | 22% |
| NYSE | 11,589 / 0 | holds | 2 / 2 Gbps | 1% fewer | 21% |
| Eurex | 13,658 / 0 | holds | 10 / 10 Gbps | 6% fewer | 23% |
| IEX | 18,525 / 0 | holds | 1 / 1 Gbps | 15% fewer | 24% |

- **Bounds:** 71,271 episodes, 0 Theorem 1 violations, Theorem 2 held everywhere.
- **Floors:** the p99.9 floor matches the 60 s result on every capture. Nasdaq's p99 floor drops to 0.5 Gbps only because the busy opening minute is a small share of 10 minutes; its p99.9 at 0.5 Gbps is still 48.5 us, the same as inline.
- **Exposure gain:** depends on load. It is smallest where the busiest minute stands far above the rest of the file (NYSE).

Commands used (2 at a time on 2 vCPU, CME alone; 269 s to 1,515 s per capture):

```bash
python -m experiments.run_real --meta data/xnas-open-meta.npz --label nasdaq_open_600s --seeds 2 --attacks_per_s 2 --gbps 0.1,0.25,0.5,1,2,5,10
python -m experiments.run_real --meta data/xeur-eobi-meta.npz --label eurex_eobi_600s --seeds 2 --attacks_per_s 2 --gbps 0.5,1,2,5,10,20
python -m experiments.run_real --meta data/xnys-open-meta.npz --label nyse_open_600s --seeds 2 --attacks_per_s 2
python -m experiments.run_real --meta data/iex-open-meta.npz --label iex_deep_600s --seeds 2 --attacks_per_s 2 --gbps 0.05,0.1,0.25,0.5,1,2,5,10
python -m experiments.run_real --meta data/glbx-open-meta.npz --label cme_cash_open_600s --seeds 2 --attacks_per_s 2
python -m experiments.make_full600
```

## Optional: the same 600 s replays on your own machine

`python -m experiments.run_full_local` downloads, extracts and replays the five captures that were limited to their busiest 60 s, this time over the full 600 s, and packages aggregate results with machine details. See [LOCAL_RUN.md](LOCAL_RUN.md) for Windows 11 steps.

## Phase 0 testbed (single-host software prototype)

`testbed/phase0/` runs SSF as real software on one Linux machine, for example a GMKtec NucBox K2. It uses network namespaces, tcpreplay at original exchange timing, Suricata 8 as the off-path inspector, tc drop rules for containment and a commit gate. The baseline is Suricata inline IPS. See [testbed/phase0/README.md](testbed/phase0/README.md). No Phase 0 results exist yet; the kit was only functionally checked in the Perplexity cloud sandbox.

## Two-server testbed (real hardware)

`testbed/twohost/` runs SSF on two Dell VxRail servers with Intel X710 10GbE ports: server-1 replays a venue capture and receives it back, server-2 is the device under test (baseline tc forward, SSF forward plus mirror to off-path Suricata 8, or inline Suricata). See [testbed/twohost/README.md](testbed/twohost/README.md).

The campaign of 30 Nov 2026 (`results/twohost/CAMPAIGN_20261130.md`, per-run rows in `campaign_runs.csv`, per-run `summary.json`/`config.json`/`traffic_meta.json` under `results/twohost/summaries/`) replayed 60 s of Nasdaq, NYSE, CME, IEX and Eurex with 50 synthetic 5-frame attack episodes and a watermark beacon every 100 µs. Every run used one RX queue, one Suricata worker (TPACKET v2), and dedicated IRQ cores (`IRQ_CPU=16`, `IRQ_CPU_A1=18`). Medians, campaign 2:

- Probe latency p50: baseline 6.68-6.81 µs, SSF 7.32-7.38 µs, inline Suricata 13.62-13.80 µs. Direct-cable calibration 0.345 µs.
- Watermark gate, 1-frame signature: every tainted order blocked, no benign order blocked, benign wait p50 45-119 µs, p99 0.24-17 ms.
- 5-frame signature: the watermark gate blocks 34-49% of tainted orders; a 2 ms hold blocks 94-100% but delays every order 2 ms.
- Detection lag 46-58 µs (1-frame), 221-237 µs (5-frame); tc drop-rule install 2.1-3.0 ms; 0 leaks after enforcement.

Raw captures and per-packet data are not committed (`runs/` is ignored); `run_campaign.sh` compresses each run's captures with zstd after its summary is written, and `analyze_twohost.py --compare` works from `summary.json` alone. Regenerate the tables and figure with `python3 experiments/collect_twohost.py` and `python3 experiments/make_campaign_fig.py`.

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
  make_real.py         real-capture tables and figure
  run_full_local.py    optional: download + full 600 s replays on another machine
  make_full600.py      60 s vs 600 s comparison
  make_diagrams.py     Figure 1 (SSF flow) and Figure 2 (evaluation pipeline)
  make_poc_report.py   proof-of-concept functional test report (TC-01 to TC-09)
tests/test_model.py    bound and gate property tests
tests/test_phase0.py   offline checks of the Phase 0 traffic builder and analyzer
testbed/phase0/        Phase 0 single-host testbed kit (topology, run, controller, gate, analyzer)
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
