# Simulation Results

All numbers come from the synthetic simulator in this repository (no live or recorded market data). Times are in microseconds. Regenerate with `python -m experiments.run_all && python -m experiments.make_results`.

## E1. Latency vs. load (10 seeds)

| load/capacity | mode | MD p50 | MD p99 | MD p99.9 | order added p99 | speculative share |
|---|---|---|---|---|---|---|
| 0.12 | AODPI (simplified) | 0.50 | 0.50 | 0.50 | 0.20 | 0.00 |
| 0.12 | Inline DPI | 2.43 | 3.10 | 3.60 | 2.83 | 0.00 |
| 0.12 | Out-of-band IDS | 0.30 | 0.30 | 0.30 | 0.00 | 1.00 |
| 0.12 | SSF (full) | 0.30 | 0.30 | 0.30 | 0.83 | 1.00 |
| 0.25 | AODPI (simplified) | 0.50 | 0.50 | 0.50 | 0.20 | 0.00 |
| 0.25 | Inline DPI | 2.43 | 3.64 | 4.53 | 3.22 | 0.00 |
| 0.25 | Out-of-band IDS | 0.30 | 0.30 | 0.30 | 0.00 | 1.00 |
| 0.25 | SSF (full) | 0.30 | 0.30 | 0.30 | 1.15 | 1.00 |
| 0.37 | AODPI (simplified) | 0.50 | 0.50 | 0.50 | 0.20 | 0.00 |
| 0.37 | Inline DPI | 2.43 | 4.74 | 6.70 | 4.42 | 0.00 |
| 0.37 | Out-of-band IDS | 0.30 | 0.30 | 0.30 | 0.00 | 1.00 |
| 0.37 | SSF (full) | 0.30 | 0.30 | 0.30 | 1.65 | 1.00 |
| 0.50 | AODPI (simplified) | 0.50 | 0.50 | 0.50 | 0.20 | 0.00 |
| 0.50 | Inline DPI | 2.54 | 12.21 | 21.54 | 10.21 | 0.00 |
| 0.50 | Out-of-band IDS | 0.30 | 0.30 | 0.30 | 0.00 | 1.00 |
| 0.50 | SSF (full) | 0.30 | 0.30 | 11.06 | 6.73 | 1.00 |
| 0.62 | AODPI (simplified) | 0.50 | 0.50 | 0.50 | 0.20 | 0.00 |
| 0.62 | Inline DPI | 2.84 | 97.16 | 132.28 | 76.14 | 0.00 |
| 0.62 | Out-of-band IDS | 0.30 | 0.30 | 0.30 | 0.00 | 1.00 |
| 0.62 | SSF (full) | 0.30 | 97.16 | 132.28 | 76.14 | 0.89 |
| 0.75 | AODPI (simplified) | 0.50 | 0.50 | 0.50 | 0.20 | 0.00 |
| 0.75 | Inline DPI | 3.33 | 274.13 | 344.37 | 221.71 | 0.00 |
| 0.75 | Out-of-band IDS | 0.30 | 0.30 | 0.30 | 0.00 | 1.00 |
| 0.75 | SSF (full) | 0.30 | 274.13 | 344.37 | 220.35 | 0.76 |
| 0.87 | AODPI (simplified) | 0.50 | 0.50 | 0.50 | 0.20 | 0.00 |
| 0.87 | Inline DPI | 5.13 | 518.86 | 613.64 | 497.52 | 0.00 |
| 0.87 | Out-of-band IDS | 0.30 | 0.30 | 0.30 | 0.00 | 1.00 |
| 0.87 | SSF (full) | 0.30 | 518.86 | 613.64 | 497.89 | 0.64 |

SSF matches out-of-band forwarding latency until bursts exceed inspection capacity. Past that point the backlog guard sends traffic inline, so SSF degrades to inline-DPI latency instead of growing its exposure.

## E2. Theorem 1 bound tightness (SSF, 10 seeds)

| cls | n | mean_W | max_W | bound | mean_ratio | max_ratio |
|---|---|---|---|---|---|---|
| low_slow | 58 | 4084.975 | 4305.305 | 4316.721 | 0.947 | 0.998 |
| malformed | 57 | 286.344 | 495.815 | 516.721 | 0.556 | 0.963 |
| poison | 59 | 278.463 | 501.143 | 520.721 | 0.537 | 0.962 |
| seq_manip | 57 | 302.615 | 526.733 | 536.721 | 0.566 | 0.985 |

Violations: **0 of 231** detected attacks exceeded the bound.

## E3. Inspection-flooding attack (6 seeds, flood 20-40 ms)

| flood_rate | mode | flagged_delivered | max_exposure | max_unverified_lag | md_p99_flood | degraded |
|---|---|---|---|---|---|---|
| 0.00 | Inline DPI | 0 | 0.00 | nan | 4.77 | 1.00 |
| 0.00 | Out-of-band IDS | 141 | 501.80 | 10.66 | 0.30 | 0.00 |
| 0.00 | SSF (full) | 141 | 501.80 | 10.66 | 0.30 | 0.00 |
| 0.50 | Inline DPI | 0 | 0.00 | nan | 21.47 | 1.00 |
| 0.50 | Out-of-band IDS | 146 | 523.34 | 34.41 | 0.30 | 0.00 |
| 0.50 | SSF (full) | 143 | 497.53 | 22.12 | 13.34 | 0.01 |
| 1.00 | Inline DPI | 0 | 0.00 | nan | 299.25 | 1.00 |
| 1.00 | Out-of-band IDS | 298 | 711.69 | 523.20 | 0.30 | 0.00 |
| 1.00 | SSF (full) | 60 | 508.41 | 22.12 | 299.25 | 0.76 |
| 1.50 | Inline DPI | 0 | 0.00 | nan | 6274.53 | 1.00 |
| 1.50 | Out-of-band IDS | 475 | 6636.21 | 6523.31 | 0.30 | 0.00 |
| 1.50 | SSF (full) | 0 | 0.00 | 22.10 | 6274.53 | 1.00 |
| 2.00 | Inline DPI | 0 | 0.00 | nan | 12458.83 | 1.00 |
| 2.00 | Out-of-band IDS | 484 | 12481.92 | 12751.80 | 0.30 | 0.00 |
| 2.00 | SSF (full) | 0 | 0.00 | 22.09 | 12458.83 | 1.00 |

`flagged_delivered` counts detectable attack packets that were forwarded before the verdict. The Theorem 2 lag bound is T + Theta + 1/R = 22.125 us.

## E4. Commit gate: tainted orders released (%) and cost (10 seeds)

| mode | settle_us | low_slow | malformed | poison | seq_manip | ord_add_p50 | ord_add_p99 | benign_discarded |
|---|---|---|---|---|---|---|---|---|
| SSF (full) | 0.00 | 86.72 | 0.00 | 0.46 | 4.67 | 0.00 | 1.65 | 0.70 |
| SSF (full) | 2.00 | 86.72 | 0.00 | 0.46 | 4.67 | 0.55 | 3.65 | 0.70 |
| SSF (full) | 5.00 | 86.58 | 0.00 | 0.46 | 4.21 | 3.54 | 6.65 | 0.70 |
| SSF (full) | 10.00 | 86.51 | 0.00 | 0.00 | 4.21 | 8.54 | 11.65 | 0.70 |
| SSF (full) | 20.00 | 86.15 | 0.00 | 0.00 | 0.47 | 18.54 | 21.65 | 0.70 |
| SSF (full) | 50.00 | 85.24 | 0.00 | 0.00 | 0.00 | 48.54 | 51.65 | 0.70 |
| SSF (full) | 100.00 | 84.05 | 0.00 | 0.00 | 0.00 | 98.54 | 101.65 | 0.70 |
| SSF (no gate) | 0.00 | 100.00 | 100.00 | 100.00 | 100.00 | 0.00 | 0.00 | 0.00 |

The gate blocks orders built on data that has not been verified. It cannot block orders built on packets that individually look clean and are only recognised as an attack later (low-and-slow, k = 20 over ~3.8 ms). A settle delay closes that gap only when it covers the attack's evidence time.

## E5. Proposition 1: gate latency vs. strategy compute time (load 0.25)

| C (us) | inline added | SSF added | Prop. 1 prediction |
|---|---|---|---|
| 0.000 | 2.251 | 1.950 | 1.950 |
| 0.500 | 2.251 | 1.450 | 1.450 |
| 1.000 | 2.251 | 0.950 | 0.950 |
| 1.500 | 2.251 | 0.450 | 0.450 |
| 2.000 | 2.251 | 0.083 | 0.083 |
| 2.500 | 2.251 | 0.019 | 0.019 |
| 3.000 | 2.251 | 0.005 | 0.005 |
| 4.000 | 2.251 | 0.000 | 0.000 |
| 6.000 | 2.251 | 0.000 | 0.000 |
| 8.000 | 2.251 | 0.000 | 0.000 |

## E6. Admission policies (20 synthetic flow populations x 400 flows)

| cap_frac | policy | rel_cost | capacity_ok |
|---|---|---|---|
| 0.250 | inline_all | 1.000 | 1.000 |
| 0.250 | risk_gated | 0.293 | 1.000 |
| 0.250 | speculate_all | 0.062 | 0.000 |
| 0.250 | trusted_only | 0.432 | 0.000 |
| 0.500 | inline_all | 1.000 | 1.000 |
| 0.500 | risk_gated | 0.137 | 1.000 |
| 0.500 | speculate_all | 0.062 | 0.000 |
| 0.500 | trusted_only | 0.432 | 0.000 |
| 0.750 | inline_all | 1.000 | 1.000 |
| 0.750 | risk_gated | 0.075 | 1.000 |
| 0.750 | speculate_all | 0.062 | 0.000 |
| 0.750 | trusted_only | 0.432 | 1.000 |
| 1.000 | inline_all | 1.000 | 1.000 |
| 1.000 | risk_gated | 0.061 | 1.000 |
| 1.000 | speculate_all | 0.062 | 1.000 |
| 1.000 | trusted_only | 0.432 | 1.000 |

`rel_cost` is expected cost relative to inline-all. `capacity_ok` is the fraction of populations where the speculative load fit inside inspection capacity (required for Theorem 1).
