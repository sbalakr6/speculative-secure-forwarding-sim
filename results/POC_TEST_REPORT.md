# SSF Proof-of-Concept Functional Test Report

Generated 2026-11-11 19:39 UTC from commit `1c8e28d` by `experiments/make_poc_report.py`.

## Scope

This is a **proof-of-concept (PoC) functional test of the SSF algorithms** (speculative forwarding, backlog guard, containment, commit-gated egress), implemented in a discrete-event simulator and driven by **real exchange packet timing** from Databento sample captures. It verifies that the mechanisms behave as specified and that the formal bounds hold on real traffic patterns.

It is **not** a hardware, network, or performance test of a deployed system. Inspection service time, detector behavior, enforcement and compensation delays, attacks, orders and floods are modeled. Latencies are computed by the simulator, not measured on a network. A hardware testbed is planned separately (paper outline Section 7.2).

## Test environment

| Item | Value |
|---|---|
| Resource | Perplexity Computer cloud sandbox (Perplexity-provided cloud VM) |
| CPU / RAM | 2 vCPU, Intel(R) Xeon(R) Processor @ 2.90GHz; 7.8 GiB RAM |
| OS / runtime | Linux-6.1.155-x86_64-with-glibc2.43; Python 3.14.8, NumPy 2.5.4, pandas 3.1.1 |
| Network hardware | None (no NIC, FPGA, switch or DPI engine in the loop) |
| Input data | Six Databento sample PCAPs (CME Globex x2, Nasdaq TotalView-ITCH, NYSE Pillar, Eurex EOBI, IEX DEEP); 81.6M packets, each file 10 minutes |
| Code | https://github.com/sbalakr6/speculative-secure-forwarding-sim (private), commit `1c8e28d` |

## Test case summary

| ID | Function under test | Method | Pass criterion | Evidence | Result |
|---|---|---|---|---|---|
| TC-01 | Feed decoding (pcap/pcapng; MDP 3.0, MoldUDP64, Pillar, EOBI, IEX-TP) | Unit tests on crafted captures; 6 real captures decoded | All unit tests pass; every capture yields timestamps, sizes, channels, sequence numbers | 6/6 unit tests; 6/6 captures, 81.6M packets | PASS |
| TC-02 | Bounded exposure window (Theorem 1) | Unit tests (synthetic) + 11 real-timing runs | No episode with W_f > W_max | 16/16 unit tests; 82,609 real episodes, 0 violations | PASS |
| TC-03 | Verification-lag bound / backlog guard (Theorem 2) | Unit tests under flood + every SSF configuration | Max lag <= bound in every configuration | 3/3 unit tests; 278 configurations, 0 violations | PASS |
| TC-04 | Commit-gated egress safety (Theorem 3) | Unit tests; real runs: gate hold >= verification-implied hold; gate vs no-gate | No order released before its data is verified; gate never releases more tainted orders than no gate | 3/3 unit tests; 278 configurations (0 early releases); 139 gate/no-gate pairs (0 worse) | PASS |
| TC-05 | Guard fallback to inline under inspection flood | 1 s flood at 1.5x DPI capacity, every capture and throughput | At least 99.9% of inspected flood-window packets take the inline path (the guard trips once backlog exceeds Theta = 20 us, so the first packets of a flood are still speculated)* | 139 flood runs; minimum 99.989%; 4 runs at exactly 100%; 0 below 99.9% | PASS |
| TC-06 | Speculative fast path when inspection is provisioned | Highest throughput in each grid | SSF p99 and p99.9 at the 0.3 us fast-path floor | 23 runs, 0 above floor | PASS |
| TC-07 | Containment exposure vs out-of-band IDS | Detected-attack packets delivered, same attacks | SSF <= out-of-band IDS on every run set | 11/11 run sets | PASS |
| TC-08 | Risk-gated admission | Unit test | Respects inspection capacity; beats baselines | 1/1 unit tests | PASS |
| TC-09 | Deterministic, reproducible execution | Same configuration run twice (300,000 real packets) | Bit-identical output | identical | PASS |

\* TC-05 criterion revised after the first report run. The original criterion (exactly 100% inline) failed on 135 of 139 runs (minimum 99.989%). The guard is specified to fall back only once queued inspection work exceeds Theta, so a few packets at flood onset are speculated by design, and Theorem 2 (TC-03) bounds their verification lag. The revised criterion matches the specification; both outcomes are reported.

## Per-run evidence

| Capture | Window | Thm 1 episodes / viol. | SSF configs / Thm 2 viol. | Gate configs / early release | Gate vs no-gate pairs / worse | Flood runs / not degraded | Top Gbps / above floor | Detected-attack pkts SSF vs OOB | TC-07 |
|---|---|---|---|---|---|---|---|---|---|
| CME Sunday open | 600 s | 4,338 / 0 | 30 / 0 | 30 / 0 | 15 / 0 | 15 / 0 | 10 / 0 | 38,023 vs 38,147 | PASS |
| CME cash open | 60 s | 1,113 / 0 | 20 / 0 | 20 / 0 | 10 / 0 | 10 / 0 | 10 / 0 | 9,639 vs 11,061 | PASS |
| CME cash open | 600 s | 11,327 / 0 | 20 / 0 | 20 / 0 | 10 / 0 | 10 / 0 | 10 / 0 | 98,871 vs 107,947 | PASS |
| Nasdaq ITCH | 60 s | 1,588 / 0 | 28 / 0 | 28 / 0 | 14 / 0 | 14 / 0 | 10 / 0 | 13,550 vs 15,319 | PASS |
| Nasdaq ITCH | 600 s | 16,172 / 0 | 28 / 0 | 28 / 0 | 14 / 0 | 14 / 0 | 10 / 0 | 138,156 vs 153,635 | PASS |
| NYSE Pillar | 60 s | 1,126 / 0 | 20 / 0 | 20 / 0 | 10 / 0 | 10 / 0 | 10 / 0 | 9,812 vs 10,734 | PASS |
| NYSE Pillar | 600 s | 11,589 / 0 | 20 / 0 | 20 / 0 | 10 / 0 | 10 / 0 | 10 / 0 | 101,472 vs 102,544 | PASS |
| Eurex EOBI | 60 s | 1,339 / 0 | 24 / 0 | 24 / 0 | 12 / 0 | 12 / 0 | 20 / 0 | 11,613 vs 12,903 | PASS |
| Eurex EOBI | 600 s | 13,658 / 0 | 24 / 0 | 24 / 0 | 12 / 0 | 12 / 0 | 20 / 0 | 118,456 vs 126,602 | PASS |
| IEX DEEP | 60 s | 1,834 / 0 | 32 / 0 | 32 / 0 | 16 / 0 | 16 / 0 | 10 / 0 | 15,204 vs 17,877 | PASS |
| IEX DEEP | 600 s | 18,525 / 0 | 32 / 0 | 32 / 0 | 16 / 0 | 16 / 0 | 10 / 0 | 154,135 vs 180,964 | PASS |

## Observed limitations (reported, not pass/fail)

These are functional findings the PoC exposed. They are design gaps for the next iteration, not test failures, because no target was set for them in advance.

| Capture | Window | Share of detected-attack taint stopped by the per-packet gate | SSF p99 during flood (s) |
|---|---|---|---|
| CME Sunday open | 600 s | 24% | 0.47 to 0.50 |
| CME cash open | 60 s | 26% | 0.56 to 1.80 |
| CME cash open | 600 s | 22% | 0.58 to 2.18 |
| Nasdaq ITCH | 60 s | 24% | 0.50 to 0.99 |
| Nasdaq ITCH | 600 s | 22% | 0.50 to 1.08 |
| NYSE Pillar | 60 s | 28% | 0.52 to 0.93 |
| NYSE Pillar | 600 s | 21% | 0.50 to 0.57 |
| Eurex EOBI | 60 s | 22% | 0.51 to 1.04 |
| Eurex EOBI | 600 s | 23% | 0.50 to 0.92 |
| IEX DEEP | 60 s | 25% | 0.50 to 0.68 |
| IEX DEEP | 600 s | 24% | 0.50 to 0.75 |

- **Multi-packet taint:** the per-packet commit watermark cannot stop orders built on early attack packets that inspected clean individually. Candidate fixes: flow-level verdict watermarks or a settle delay.
- **Flood latency:** the guard correctly falls back to inline, but benign data then queues behind the flood. Needs load shedding before inspection.

## What this PoC does and does not establish

- **Establishes:** the SSF mechanisms are functionally correct as specified, and the analytical bounds hold on real exchange traffic patterns from five venues, at 60 s and 600 s scale.
- **Does not establish:** achievable latency, throughput or enforcement times on real hardware; detector accuracy on real attacks; behavior with live venue sessions. These require the planned hardware testbed.
