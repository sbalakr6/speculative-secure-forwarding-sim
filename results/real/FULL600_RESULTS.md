# Full 600 s replays vs. busiest 60 s

Same captures, same settings (2 seeds, 2 attacks/s, same DPI throughput grid, 1 s flood at 1.5x DPI capacity mid-capture). Only the replayed window differs: the busiest 60 s versus the whole 600 s file. Benign timing, sizes and channels are real; attacks, detector, containment, orders and floods are modeled. Run on the Perplexity Computer cloud sandbox (2 vCPU Intel Xeon @ 2.90 GHz, 7.8 GiB RAM).

| Capture | Window | Thm 1 episodes / violations (max W/W_max) | Thm 2 | SSF p99 floor from | SSF p99.9 floor from | Inline p99 at p99 floor (us) | Detected-attack pkts SSF vs OOB (inline) | SSF fewer than OOB | Gate stopped | SSF p99 during flood (s) |
|---|---|---|---|---|---|---|---|---|---|---|
| CME cash open | 60 s | 1,113 / 0 (0.999) | holds | 5 Gbps | 5 Gbps | 4.8 | 9,639 vs 11,061 (7,230) | 13% | 503/1,932 (26%) | 0.56 to 1.80 |
| CME cash open | 600 s | 11,327 / 0 (0.999) | holds | 5 Gbps | 5 Gbps | 4.7 | 98,871 vs 107,947 (72,560) | 8% | 3,878/17,554 (22%) | 0.58 to 2.18 |
| Nasdaq ITCH | 60 s | 1,588 / 0 (0.997) | holds | 1 Gbps | 1 Gbps | 14.1 | 13,550 vs 15,319 (9,989) | 12% | 409/1,695 (24%) | 0.50 to 0.99 |
| Nasdaq ITCH | 600 s | 16,172 / 0 (0.999) | holds | 0.5 Gbps | 1 Gbps | 16.9 | 138,156 vs 153,635 (101,381) | 10% | 3,143/14,276 (22%) | 0.50 to 1.08 |
| NYSE Pillar | 60 s | 1,126 / 0 (0.999) | holds | 2 Gbps | 2 Gbps | 16.0 | 9,812 vs 10,734 (7,230) | 9% | 419/1,481 (28%) | 0.52 to 0.93 |
| NYSE Pillar | 600 s | 11,589 / 0 (0.999) | holds | 2 Gbps | 2 Gbps | 12.3 | 101,472 vs 102,544 (72,560) | 1% | 1,788/8,391 (21%) | 0.50 to 0.57 |
| Eurex EOBI | 60 s | 1,339 / 0 (0.997) | holds | 10 Gbps | 10 Gbps | 2.9 | 11,613 vs 12,903 (8,676) | 10% | 303/1,405 (22%) | 0.51 to 1.04 |
| Eurex EOBI | 600 s | 13,658 / 0 (0.999) | holds | 10 Gbps | 10 Gbps | 2.9 | 118,456 vs 126,602 (87,072) | 6% | 2,472/10,627 (23%) | 0.50 to 0.92 |
| IEX DEEP | 60 s | 1,834 / 0 (0.998) | holds | 1 Gbps | 1 Gbps | 7.6 | 15,204 vs 17,877 (11,416) | 15% | 158/643 (25%) | 0.50 to 0.68 |
| IEX DEEP | 600 s | 18,525 / 0 (0.999) | holds | 1 Gbps | 1 Gbps | 7.1 | 154,135 vs 180,964 (115,864) | 15% | 1,511/6,282 (24%) | 0.50 to 0.75 |

SSF floor = lowest swept DPI throughput at which SSF's mean market-data p99 equals the 0.3 us fast-path latency; the p99.9 floor uses p99.9 instead. Over 600 s the busiest minute is a small share of packets, so it can move from p99 into p99.9: use the p99.9 floor (or the 60 s result) for sizing. Gate stopped = orders tainted by detected attacks that the commit gate discarded.

## CME cash open: market-data p99 (us) by DPI Gbps

| Gbps | 60 s inline | 600 s inline | 60 s SSF | 600 s SSF |
|---|---|---|---|---|
| 0.5 | 427,310.77 | 401,958.30 | 427,310.77 | 401,958.23 |
| 1 | 19,652.75 | 8,586.67 | 19,652.75 | 8,586.66 |
| 2 | 96.96 | 56.29 | 96.96 | 56.29 |
| 5 | 4.83 | 4.70 | 0.30 | 0.30 |
| 10 | 2.97 | 2.97 | 0.30 | 0.30 |

## Nasdaq ITCH: market-data p99 (us) by DPI Gbps

| Gbps | 60 s inline | 600 s inline | 60 s SSF | 600 s SSF |
|---|---|---|---|---|
| 0.1 | 3,514,134.08 | 3,251,613.58 | 3,514,134.07 | 3,251,613.16 |
| 0.25 | 337,637.54 | 239,962.47 | 337,637.44 | 239,962.33 |
| 0.5 | 42.77 | 16.85 | 42.76 | 0.30 |
| 1 | 14.07 | 4.24 | 0.30 | 0.30 |
| 2 | 7.84 | 2.83 | 0.30 | 0.30 |
| 5 | 4.20 | 2.19 | 0.30 | 0.30 |
| 10 | 2.99 | 1.99 | 0.30 | 0.30 |

## NYSE Pillar: market-data p99 (us) by DPI Gbps

| Gbps | 60 s inline | 600 s inline | 60 s SSF | 600 s SSF |
|---|---|---|---|---|
| 0.5 | 5,754,925.16 | 5,611,786.20 | 5,754,925.16 | 5,611,786.02 |
| 1 | 42,753.12 | 21,787.09 | 42,753.11 | 21,787.09 |
| 2 | 15.98 | 12.30 | 0.30 | 0.30 |
| 5 | 5.79 | 4.31 | 0.30 | 0.30 |
| 10 | 3.37 | 2.96 | 0.30 | 0.30 |

## Eurex EOBI: market-data p99 (us) by DPI Gbps

| Gbps | 60 s inline | 600 s inline | 60 s SSF | 600 s SSF |
|---|---|---|---|---|
| 0.5 | 677,681.35 | 332,179.70 | 677,681.35 | 332,179.64 |
| 1 | 163,535.24 | 49,164.94 | 163,535.24 | 49,164.92 |
| 2 | 8,127.90 | 2,447.99 | 8,127.90 | 2,447.99 |
| 5 | 119.37 | 88.20 | 119.37 | 88.20 |
| 10 | 2.92 | 2.92 | 0.30 | 0.30 |
| 20 | 2.36 | 2.36 | 0.30 | 0.30 |

## IEX DEEP: market-data p99 (us) by DPI Gbps

| Gbps | 60 s inline | 600 s inline | 60 s SSF | 600 s SSF |
|---|---|---|---|---|
| 0.05 | 1,233.29 | 1,204.82 | 1,233.29 | 1,204.82 |
| 0.1 | 326.24 | 288.86 | 326.24 | 288.86 |
| 0.25 | 101.29 | 89.92 | 101.29 | 89.92 |
| 0.5 | 37.56 | 33.70 | 37.56 | 33.70 |
| 1 | 7.62 | 7.14 | 0.30 | 0.30 |
| 2 | 2.71 | 2.71 | 0.30 | 0.30 |
| 5 | 2.16 | 2.16 | 0.30 | 0.30 |
| 10 | 1.98 | 1.98 | 0.30 | 0.30 |
