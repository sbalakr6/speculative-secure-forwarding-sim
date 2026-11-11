# Real CME Packet-Timing Replay Results

Benign traffic is replayed from Databento sample PCAPs of CME Globex MDP 3.0 multicast (capture timestamps, frame sizes, and multicast channels are real). Attacks, the detector, containment, order generation, the AODPI baseline, and floods are modeled exactly as in the synthetic runs. Inspection service time = frame bytes x 8 / DPI throughput, swept in Gbps. The same applies to the Nasdaq TotalView-ITCH (MoldUDP64) capture. Times are in microseconds. Means over seeds (3 for the CME Sunday open, 2 for the 60 s windows); seeds vary only the modeled parts.

## cme_sunday_open

### Market-data latency vs. DPI throughput

| DPI Gbps | mode | mean DPI util | MD p50 | MD p99 | MD p99.9 | order added p99 | speculative share |
|---|---|---|---|---|---|---|---|
| 0.500 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 0.500 | Inline DPI | 0.031 | 15.405 | 6750.049 | 9474.535 | 5799.666 | 0.000 |
| 0.500 | Out-of-band IDS | 0.031 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 0.500 | SSF (full) | 0.031 | 0.300 | 6750.044 | 9474.527 | 5799.774 | 0.818 |
| 1.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 1.000 | Inline DPI | 0.016 | 6.712 | 1235.805 | 1888.604 | 1035.165 | 0.000 |
| 1.000 | Out-of-band IDS | 0.016 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 1.000 | SSF (full) | 0.016 | 0.300 | 1235.805 | 1888.604 | 1035.184 | 0.916 |
| 2.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 2.000 | Inline DPI | 0.008 | 3.712 | 7.972 | 11.942 | 7.609 | 0.000 |
| 2.000 | Out-of-band IDS | 0.008 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 2.000 | SSF (full) | 0.008 | 0.300 | 0.300 | 0.300 | 5.765 | 1.000 |
| 5.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 5.000 | Inline DPI | 0.003 | 2.488 | 4.139 | 4.687 | 3.839 | 0.000 |
| 5.000 | Out-of-band IDS | 0.003 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 5.000 | SSF (full) | 0.003 | 0.300 | 0.300 | 0.300 | 2.200 | 1.000 |
| 10.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 10.000 | Inline DPI | 0.002 | 2.112 | 2.970 | 2.970 | 2.670 | 0.000 |
| 10.000 | Out-of-band IDS | 0.002 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 10.000 | SSF (full) | 0.002 | 0.300 | 0.300 | 0.300 | 1.092 | 1.000 |

### Theorem 1 (exposure window) check

SSF, detected attacks with at least one delivered malicious packet: n = 4338, violations = 0, max W/W_max = 0.999, mean = 0.419.

| gbps | n | max_W | max_bound | max_ratio |
|---|---|---|---|---|
| 0.50 | 866.00 | 11471.33 | 15690.90 | 0.73 |
| 1.00 | 868.00 | 4308.24 | 7091.13 | 0.61 |
| 2.00 | 868.00 | 4307.44 | 4583.84 | 0.94 |
| 5.00 | 868.00 | 4306.96 | 4311.76 | 1.00 |
| 10.00 | 868.00 | 4306.80 | 4309.07 | 1.00 |

### Theorem 2 (verification-lag) check

| scenario | gbps | lag_max | bound | spec_frac | holds |
|---|---|---|---|---|---|
| flood | 0.500 | 44.861 | 44.892 | 0.775 | True |
| flood | 1.000 | 33.001 | 33.196 | 0.828 | True |
| flood | 2.000 | 26.802 | 27.348 | 0.827 | True |
| flood | 5.000 | 23.051 | 23.839 | 0.659 | True |
| flood | 10.000 | 22.154 | 22.670 | 0.491 | True |
| normal | 0.500 | 44.861 | 44.892 | 0.818 | True |
| normal | 1.000 | 33.001 | 33.196 | 0.916 | True |
| normal | 2.000 | 26.802 | 27.348 | 1.000 | True |
| normal | 5.000 | 6.257 | 23.839 | 1.000 | True |
| normal | 10.000 | 3.567 | 22.670 | 1.000 | True |

### Flood (1 s at 1.5x DPI capacity, mid-capture)

| gbps | mode | mal_delivered | md_p99 | md_p99_flood | degraded |
|---|---|---|---|---|---|
| 0.50 | Inline DPI | 1925.00 | 7154.27 | 498594.75 | 1.00 |
| 0.50 | Out-of-band IDS | 2824.67 | 0.30 | 0.30 | 0.00 |
| 0.50 | SSF (full) | 2790.00 | 7154.27 | 498594.75 | 1.00 |
| 1.00 | Inline DPI | 1925.00 | 1355.89 | 482278.71 | 1.00 |
| 1.00 | Out-of-band IDS | 2659.67 | 0.30 | 0.30 | 0.00 |
| 1.00 | SSF (full) | 2651.00 | 1355.89 | 482278.71 | 1.00 |
| 2.00 | Inline DPI | 1925.00 | 8.30 | 473843.42 | 1.00 |
| 2.00 | Out-of-band IDS | 2617.33 | 0.30 | 0.30 | 0.00 |
| 2.00 | SSF (full) | 2616.33 | 0.30 | 473843.42 | 1.00 |
| 5.00 | Inline DPI | 1925.00 | 4.14 | 468636.43 | 1.00 |
| 5.00 | Out-of-band IDS | 2583.00 | 0.30 | 0.30 | 0.00 |
| 5.00 | SSF (full) | 2582.00 | 0.30 | 468636.43 | 1.00 |
| 10.00 | Inline DPI | 1925.00 | 2.97 | 467238.49 | 1.00 |
| 10.00 | Out-of-band IDS | 2582.00 | 0.30 | 0.30 | 0.00 |
| 10.00 | SSF (full) | 2581.00 | 0.30 | 467238.49 | 1.00 |

### Commit gate (orders tainted by detected attacks, all Gbps and seeds)

| mode | tainted_det | released |
|---|---|---|
| SSF (full) | 1050 | 803 |
| SSF (no gate) | 1050 | 1050 |

## cme_cash_open_60s

### Market-data latency vs. DPI throughput

| DPI Gbps | mode | mean DPI util | MD p50 | MD p99 | MD p99.9 | order added p99 | speculative share |
|---|---|---|---|---|---|---|---|
| 0.500 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 0.500 | Inline DPI | 0.712 | 7333.399 | 427310.772 | 471808.690 | 459715.205 | 0.000 |
| 0.500 | Out-of-band IDS | 0.712 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 0.500 | SSF (full) | 0.712 | 7333.386 | 427310.767 | 471808.690 | 459718.732 | 0.211 |
| 1.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 1.000 | Inline DPI | 0.356 | 12.024 | 19652.753 | 29955.338 | 28528.926 | 0.000 |
| 1.000 | Out-of-band IDS | 0.356 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 1.000 | SSF (full) | 0.356 | 0.300 | 19652.748 | 29955.338 | 28529.116 | 0.722 |
| 2.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 2.000 | Inline DPI | 0.178 | 5.504 | 96.963 | 556.739 | 248.240 | 0.000 |
| 2.000 | Out-of-band IDS | 0.178 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 2.000 | SSF (full) | 0.178 | 0.300 | 96.963 | 556.739 | 248.268 | 0.979 |
| 5.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 5.000 | Inline DPI | 0.071 | 2.987 | 4.835 | 5.605 | 4.649 | 0.000 |
| 5.000 | Out-of-band IDS | 0.071 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 5.000 | SSF (full) | 0.071 | 0.300 | 0.300 | 0.300 | 2.364 | 1.000 |
| 10.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 10.000 | Inline DPI | 0.036 | 2.342 | 2.970 | 2.971 | 2.670 | 0.000 |
| 10.000 | Out-of-band IDS | 0.036 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 10.000 | SSF (full) | 0.036 | 0.300 | 0.300 | 0.300 | 1.110 | 1.000 |

### Theorem 1 (exposure window) check

SSF, detected attacks with at least one delivered malicious packet: n = 1113, violations = 0, max W/W_max = 0.999, mean = 0.347.

| gbps | n | max_W | max_bound | max_ratio |
|---|---|---|---|---|
| 0.50 | 195.00 | 476351.92 | 479968.45 | 0.99 |
| 1.00 | 225.00 | 4790.90 | 35471.64 | 0.14 |
| 2.00 | 231.00 | 4306.77 | 6318.59 | 0.68 |
| 5.00 | 231.00 | 4303.01 | 4316.12 | 1.00 |
| 10.00 | 231.00 | 4302.85 | 4309.29 | 1.00 |

### Theorem 2 (verification-lag) check

| scenario | gbps | lag_max | bound | spec_frac | holds |
|---|---|---|---|---|---|
| flood | 0.500 | 44.884 | 44.892 | 0.184 | True |
| flood | 1.000 | 33.195 | 33.196 | 0.651 | True |
| flood | 2.000 | 27.333 | 27.348 | 0.850 | True |
| flood | 5.000 | 22.989 | 23.839 | 0.776 | True |
| flood | 10.000 | 22.216 | 22.670 | 0.654 | True |
| normal | 0.500 | 44.884 | 44.892 | 0.211 | True |
| normal | 1.000 | 33.195 | 33.196 | 0.722 | True |
| normal | 2.000 | 27.333 | 27.348 | 0.979 | True |
| normal | 5.000 | 10.624 | 23.839 | 1.000 | True |
| normal | 10.000 | 3.788 | 22.670 | 1.000 | True |

### Flood (1 s at 1.5x DPI capacity, mid-capture)

| gbps | mode | mal_delivered | md_p99 | md_p99_flood | degraded |
|---|---|---|---|---|---|
| 0.50 | Inline DPI | 759.50 | 1719424.62 | 1800808.65 | 1.00 |
| 0.50 | Out-of-band IDS | 1508.50 | 0.30 | 0.30 | 0.00 |
| 0.50 | SSF (full) | 860.50 | 1719424.62 | 1800808.65 | 1.00 |
| 1.00 | Inline DPI | 759.50 | 874407.27 | 1107255.41 | 1.00 |
| 1.00 | Out-of-band IDS | 1163.50 | 0.30 | 0.30 | 0.00 |
| 1.00 | SSF (full) | 1018.00 | 874407.22 | 1107255.41 | 1.00 |
| 2.00 | Inline DPI | 759.50 | 594728.25 | 800918.40 | 1.00 |
| 2.00 | Out-of-band IDS | 1071.50 | 0.30 | 0.30 | 0.00 |
| 2.00 | SSF (full) | 1037.00 | 594728.18 | 800918.40 | 1.00 |
| 5.00 | Inline DPI | 759.50 | 437891.43 | 616779.14 | 1.00 |
| 5.00 | Out-of-band IDS | 1038.00 | 0.30 | 0.30 | 0.00 |
| 5.00 | SSF (full) | 1020.00 | 437891.22 | 616779.14 | 1.00 |
| 10.00 | Inline DPI | 759.50 | 386781.15 | 555384.03 | 1.00 |
| 10.00 | Out-of-band IDS | 1038.50 | 0.30 | 0.30 | 0.00 |
| 10.00 | SSF (full) | 1020.50 | 386780.70 | 555384.03 | 1.00 |

### Commit gate (orders tainted by detected attacks, all Gbps and seeds)

| mode | tainted_det | released |
|---|---|---|
| SSF (full) | 1932 | 1429 |
| SSF (no gate) | 1932 | 1932 |

## nasdaq_open_60s

### Market-data latency vs. DPI throughput

| DPI Gbps | mode | mean DPI util | MD p50 | MD p99 | MD p99.9 | order added p99 | speculative share |
|---|---|---|---|---|---|---|---|
| 0.100 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 0.100 | Inline DPI | 0.439 | 178.299 | 3514134.075 | 3530499.044 | 3522555.839 | 0.000 |
| 0.100 | Out-of-band IDS | 0.439 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 0.100 | SSF (full) | 0.439 | 178.298 | 3514134.074 | 3530499.043 | 3522555.839 | 0.401 |
| 0.250 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 0.250 | Inline DPI | 0.176 | 5.128 | 337637.542 | 356125.641 | 355023.883 | 0.000 |
| 0.250 | Out-of-band IDS | 0.176 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 0.250 | SSF (full) | 0.176 | 0.300 | 337637.436 | 356125.641 | 355023.926 | 0.772 |
| 0.500 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 0.500 | Inline DPI | 0.088 | 3.464 | 42.769 | 511.622 | 73.795 | 0.000 |
| 0.500 | Out-of-band IDS | 0.088 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 0.500 | SSF (full) | 0.088 | 0.300 | 42.757 | 511.620 | 74.612 | 0.968 |
| 1.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 1.000 | Inline DPI | 0.044 | 2.632 | 14.069 | 15.939 | 13.592 | 0.000 |
| 1.000 | Out-of-band IDS | 0.044 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 1.000 | SSF (full) | 0.044 | 0.300 | 0.300 | 0.300 | 9.897 | 1.000 |
| 2.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 2.000 | Inline DPI | 0.022 | 2.216 | 7.840 | 8.303 | 7.444 | 0.000 |
| 2.000 | Out-of-band IDS | 0.022 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 2.000 | SSF (full) | 0.022 | 0.300 | 0.300 | 0.300 | 3.563 | 1.000 |
| 5.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 5.000 | Inline DPI | 0.009 | 1.966 | 4.197 | 4.229 | 3.825 | 0.000 |
| 5.000 | Out-of-band IDS | 0.009 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 5.000 | SSF (full) | 0.009 | 0.300 | 0.300 | 0.300 | 0.666 | 1.000 |
| 10.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 10.000 | Inline DPI | 0.004 | 1.883 | 2.994 | 3.014 | 2.617 | 0.000 |
| 10.000 | Out-of-band IDS | 0.004 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 10.000 | SSF (full) | 0.004 | 0.300 | 0.300 | 0.300 | 0.270 | 1.000 |

### Theorem 1 (exposure window) check

SSF, detected attacks with at least one delivered malicious packet: n = 1588, violations = 0, max W/W_max = 0.997, mean = 0.437.

| gbps | n | max_W | max_bound | max_ratio |
|---|---|---|---|---|
| 0.10 | 213.00 | 3518617.53 | 3537480.97 | 0.99 |
| 0.25 | 226.00 | 359643.49 | 360889.69 | 1.00 |
| 0.50 | 229.00 | 4277.00 | 5395.82 | 0.79 |
| 1.00 | 230.00 | 4275.40 | 4330.44 | 0.99 |
| 2.00 | 230.00 | 4274.60 | 4314.89 | 0.99 |
| 5.00 | 230.00 | 4274.12 | 4309.89 | 0.99 |
| 10.00 | 230.00 | 4273.96 | 4308.35 | 0.99 |

### Theorem 2 (verification-lag) check

| scenario | gbps | lag_max | bound | spec_frac | holds |
|---|---|---|---|---|---|
| flood | 0.100 | 141.553 | 142.940 | 0.377 | True |
| flood | 0.250 | 65.503 | 70.076 | 0.731 | True |
| flood | 0.500 | 45.618 | 45.788 | 0.905 | True |
| flood | 1.000 | 28.514 | 33.644 | 0.902 | True |
| flood | 2.000 | 22.329 | 27.572 | 0.840 | True |
| flood | 5.000 | 22.587 | 23.929 | 0.697 | True |
| flood | 10.000 | 22.212 | 22.714 | 0.542 | True |
| normal | 0.100 | 141.553 | 142.940 | 0.401 | True |
| normal | 0.250 | 65.503 | 70.076 | 0.772 | True |
| normal | 0.500 | 45.618 | 45.788 | 0.968 | True |
| normal | 1.000 | 22.857 | 33.644 | 1.000 | True |
| normal | 2.000 | 9.393 | 27.572 | 1.000 | True |
| normal | 5.000 | 4.392 | 23.929 | 1.000 | True |
| normal | 10.000 | 2.848 | 22.714 | 1.000 | True |

### Flood (1 s at 1.5x DPI capacity, mid-capture)

| gbps | mode | mal_delivered | md_p99 | md_p99_flood | degraded |
|---|---|---|---|---|---|
| 0.10 | Inline DPI | 764.00 | 3514134.08 | 989568.59 | 1.00 |
| 0.10 | Out-of-band IDS | 1487.00 | 0.30 | 0.30 | 0.00 |
| 0.10 | SSF (full) | 821.50 | 3514134.07 | 989568.59 | 1.00 |
| 0.25 | Inline DPI | 764.00 | 392487.17 | 693490.33 | 1.00 |
| 0.25 | Out-of-band IDS | 1280.50 | 0.30 | 0.30 | 0.00 |
| 0.25 | SSF (full) | 1034.00 | 392486.96 | 693490.33 | 1.00 |
| 0.50 | Inline DPI | 764.00 | 299439.72 | 593886.28 | 1.00 |
| 0.50 | Out-of-band IDS | 1136.00 | 0.30 | 0.30 | 0.00 |
| 0.50 | SSF (full) | 1103.00 | 299439.47 | 593886.28 | 1.00 |
| 1.00 | Inline DPI | 764.00 | 255812.95 | 543715.02 | 1.00 |
| 1.00 | Out-of-band IDS | 1068.50 | 0.30 | 0.30 | 0.00 |
| 1.00 | SSF (full) | 1045.50 | 255812.71 | 543715.02 | 1.00 |
| 2.00 | Inline DPI | 764.00 | 233691.37 | 518392.71 | 1.00 |
| 2.00 | Out-of-band IDS | 1054.00 | 0.30 | 0.30 | 0.00 |
| 2.00 | SSF (full) | 1032.00 | 233690.68 | 518392.71 | 1.00 |
| 5.00 | Inline DPI | 764.00 | 219491.75 | 502868.74 | 1.00 |
| 5.00 | Out-of-band IDS | 1041.50 | 0.30 | 0.30 | 0.00 |
| 5.00 | SSF (full) | 1023.50 | 219491.59 | 502868.74 | 1.00 |
| 10.00 | Inline DPI | 764.00 | 214994.72 | 497752.34 | 1.00 |
| 10.00 | Out-of-band IDS | 1038.00 | 0.30 | 0.30 | 0.00 |
| 10.00 | SSF (full) | 1020.00 | 214994.39 | 497752.34 | 1.00 |

### Commit gate (orders tainted by detected attacks, all Gbps and seeds)

| mode | tainted_det | released |
|---|---|---|
| SSF (full) | 1695 | 1286 |
| SSF (no gate) | 1695 | 1695 |

## nyse_open_60s

### Market-data latency vs. DPI throughput

| DPI Gbps | mode | mean DPI util | MD p50 | MD p99 | MD p99.9 | order added p99 | speculative share |
|---|---|---|---|---|---|---|---|
| 0.500 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 0.500 | Inline DPI | 0.540 | 765222.040 | 5754925.162 | 5800967.134 | 2946419.283 | 0.000 |
| 0.500 | Out-of-band IDS | 0.540 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 0.500 | SSF (full) | 0.540 | 765221.471 | 5754925.160 | 5800967.134 | 2946419.393 | 0.318 |
| 1.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 1.000 | Inline DPI | 0.270 | 13.368 | 42753.124 | 47416.657 | 21723.820 | 0.000 |
| 1.000 | Out-of-band IDS | 0.270 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 1.000 | SSF (full) | 0.270 | 0.300 | 42753.114 | 47416.656 | 21724.381 | 0.769 |
| 2.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 2.000 | Inline DPI | 0.135 | 4.801 | 15.983 | 20.879 | 11.911 | 0.000 |
| 2.000 | Out-of-band IDS | 0.135 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 2.000 | SSF (full) | 0.135 | 0.300 | 0.300 | 0.300 | 8.907 | 1.000 |
| 5.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 5.000 | Inline DPI | 0.054 | 2.299 | 5.788 | 7.102 | 4.698 | 0.000 |
| 5.000 | Out-of-band IDS | 0.054 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 5.000 | SSF (full) | 0.054 | 0.300 | 0.300 | 0.300 | 1.855 | 1.000 |
| 10.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 10.000 | Inline DPI | 0.027 | 1.969 | 3.368 | 3.857 | 2.907 | 0.000 |
| 10.000 | Out-of-band IDS | 0.027 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 10.000 | SSF (full) | 0.027 | 0.300 | 0.300 | 0.300 | 0.843 | 1.000 |

### Theorem 1 (exposure window) check

SSF, detected attacks with at least one delivered malicious packet: n = 1126, violations = 0, max W/W_max = 0.999, mean = 0.442.

| gbps | n | max_W | max_bound | max_ratio |
|---|---|---|---|---|
| 0.50 | 207.00 | 5804931.02 | 5808216.01 | 1.00 |
| 1.00 | 226.00 | 36960.88 | 52500.25 | 0.76 |
| 2.00 | 231.00 | 4296.60 | 4383.69 | 0.98 |
| 5.00 | 231.00 | 4296.12 | 4315.77 | 1.00 |
| 10.00 | 231.00 | 4295.96 | 4310.34 | 1.00 |

### Theorem 2 (verification-lag) check

| scenario | gbps | lag_max | bound | spec_frac | holds |
|---|---|---|---|---|---|
| flood | 0.500 | 44.635 | 44.636 | 0.276 | True |
| flood | 1.000 | 33.067 | 33.068 | 0.698 | True |
| flood | 2.000 | 27.214 | 27.284 | 0.866 | True |
| flood | 5.000 | 22.892 | 23.814 | 0.743 | True |
| flood | 10.000 | 22.154 | 22.657 | 0.599 | True |
| normal | 0.500 | 44.635 | 44.636 | 0.318 | True |
| normal | 1.000 | 33.067 | 33.068 | 0.769 | True |
| normal | 2.000 | 27.214 | 27.284 | 1.000 | True |
| normal | 5.000 | 10.267 | 23.814 | 1.000 | True |
| normal | 10.000 | 4.841 | 22.657 | 1.000 | True |

### Flood (1 s at 1.5x DPI capacity, mid-capture)

| gbps | mode | mal_delivered | md_p99 | md_p99_flood | degraded |
|---|---|---|---|---|---|
| 0.50 | Inline DPI | 759.50 | 5754925.16 | 932407.25 | 1.00 |
| 0.50 | Out-of-band IDS | 1389.50 | 0.30 | 0.30 | 0.00 |
| 0.50 | SSF (full) | 947.50 | 5754925.16 | 932407.25 | 1.00 |
| 1.00 | Inline DPI | 759.50 | 409678.23 | 714487.01 | 1.00 |
| 1.00 | Out-of-band IDS | 1131.00 | 0.30 | 0.30 | 0.00 |
| 1.00 | SSF (full) | 1037.00 | 409678.16 | 714487.01 | 1.00 |
| 2.00 | Inline DPI | 759.50 | 299286.92 | 605102.99 | 1.00 |
| 2.00 | Out-of-band IDS | 1057.50 | 0.30 | 0.30 | 0.00 |
| 2.00 | SSF (full) | 1039.50 | 299286.63 | 605102.99 | 1.00 |
| 5.00 | Inline DPI | 759.50 | 240607.52 | 539222.38 | 1.00 |
| 5.00 | Out-of-band IDS | 1037.00 | 0.30 | 0.30 | 0.00 |
| 5.00 | SSF (full) | 1019.00 | 240606.61 | 539222.38 | 1.00 |
| 10.00 | Inline DPI | 759.50 | 220732.05 | 517177.52 | 1.00 |
| 10.00 | Out-of-band IDS | 1033.50 | 0.30 | 0.30 | 0.00 |
| 10.00 | SSF (full) | 1015.50 | 220731.94 | 517177.52 | 1.00 |

### Commit gate (orders tainted by detected attacks, all Gbps and seeds)

| mode | tainted_det | released |
|---|---|---|
| SSF (full) | 1481 | 1062 |
| SSF (no gate) | 1481 | 1481 |

## eurex_eobi_60s

### Market-data latency vs. DPI throughput

| DPI Gbps | mode | mean DPI util | MD p50 | MD p99 | MD p99.9 | order added p99 | speculative share |
|---|---|---|---|---|---|---|---|
| 0.500 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 0.500 | Inline DPI | 0.473 | 1295.661 | 677681.352 | 709202.219 | 108709.867 | 0.000 |
| 0.500 | Out-of-band IDS | 0.473 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 0.500 | SSF (full) | 0.473 | 1295.661 | 677681.352 | 709202.219 | 108709.867 | 0.130 |
| 1.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 1.000 | Inline DPI | 0.237 | 62.648 | 163535.241 | 168826.005 | 28214.328 | 0.000 |
| 1.000 | Out-of-band IDS | 0.237 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 1.000 | SSF (full) | 0.237 | 62.648 | 163535.240 | 168826.005 | 28214.464 | 0.337 |
| 2.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 2.000 | Inline DPI | 0.118 | 18.331 | 8127.905 | 11865.920 | 2971.952 | 0.000 |
| 2.000 | Out-of-band IDS | 0.118 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 2.000 | SSF (full) | 0.118 | 0.300 | 8127.896 | 11865.920 | 2971.954 | 0.623 |
| 5.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 5.000 | Inline DPI | 0.047 | 5.117 | 119.373 | 226.729 | 145.158 | 0.000 |
| 5.000 | Out-of-band IDS | 0.047 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 5.000 | SSF (full) | 0.047 | 0.300 | 119.373 | 226.729 | 145.313 | 0.953 |
| 10.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 10.000 | Inline DPI | 0.024 | 2.890 | 2.922 | 2.928 | 2.622 | 0.000 |
| 10.000 | Out-of-band IDS | 0.024 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 10.000 | SSF (full) | 0.024 | 0.300 | 0.300 | 0.300 | 1.235 | 1.000 |
| 20.000 | AODPI (simplified) | 0.000 | 0.500 | 0.500 | 0.500 | 0.200 | 0.000 |
| 20.000 | Inline DPI | 0.012 | 2.342 | 2.361 | 2.364 | 2.061 | 0.000 |
| 20.000 | Out-of-band IDS | 0.012 | 0.300 | 0.300 | 0.300 | 0.000 | 1.000 |
| 20.000 | SSF (full) | 0.012 | 0.300 | 0.300 | 0.300 | 0.676 | 1.000 |

### Theorem 1 (exposure window) check

SSF, detected attacks with at least one delivered malicious packet: n = 1339, violations = 0, max W/W_max = 0.997, mean = 0.321.

| gbps | n | max_W | max_bound | max_ratio |
|---|---|---|---|---|
| 0.50 | 204.00 | 673968.77 | 715636.40 | 0.95 |
| 1.00 | 217.00 | 169345.79 | 174576.84 | 0.99 |
| 2.00 | 226.00 | 11914.53 | 17108.75 | 0.89 |
| 5.00 | 230.00 | 4295.04 | 4677.39 | 0.92 |
| 10.00 | 231.00 | 4294.88 | 4308.59 | 1.00 |
| 20.00 | 231.00 | 4294.80 | 4307.62 | 1.00 |

### Theorem 2 (verification-lag) check

| scenario | gbps | lag_max | bound | spec_frac | holds |
|---|---|---|---|---|---|
| flood | 0.500 | 44.027 | 44.060 | 0.117 | True |
| flood | 1.000 | 32.780 | 32.780 | 0.296 | True |
| flood | 2.000 | 27.107 | 27.140 | 0.501 | True |
| flood | 5.000 | 23.728 | 23.756 | 0.610 | True |
| flood | 10.000 | 22.154 | 22.628 | 0.478 | True |
| flood | 20.000 | 21.856 | 22.064 | 0.317 | True |
| normal | 0.500 | 44.027 | 44.060 | 0.130 | True |
| normal | 1.000 | 32.780 | 32.780 | 0.337 | True |
| normal | 2.000 | 27.107 | 27.140 | 0.623 | True |
| normal | 5.000 | 23.728 | 23.756 | 0.953 | True |
| normal | 10.000 | 3.090 | 22.628 | 1.000 | True |
| normal | 20.000 | 2.124 | 22.064 | 1.000 | True |

### Flood (1 s at 1.5x DPI capacity, mid-capture)

| gbps | mode | mal_delivered | md_p99 | md_p99_flood | degraded |
|---|---|---|---|---|---|
| 0.50 | Inline DPI | 759.50 | 891795.86 | 1040746.35 | 1.00 |
| 0.50 | Out-of-band IDS | 1377.50 | 0.30 | 0.30 | 0.00 |
| 0.50 | SSF (full) | 932.50 | 891795.86 | 1040746.35 | 1.00 |
| 1.00 | Inline DPI | 759.50 | 608695.46 | 770109.52 | 1.00 |
| 1.00 | Out-of-band IDS | 1175.00 | 0.30 | 0.30 | 0.00 |
| 1.00 | SSF (full) | 993.50 | 608695.46 | 770109.52 | 1.00 |
| 2.00 | Inline DPI | 759.50 | 483847.56 | 634368.39 | 1.00 |
| 2.00 | Out-of-band IDS | 1078.00 | 0.30 | 0.30 | 0.00 |
| 2.00 | SSF (full) | 1023.00 | 483847.56 | 634368.39 | 1.00 |
| 5.00 | Inline DPI | 759.50 | 416722.33 | 552694.68 | 1.00 |
| 5.00 | Out-of-band IDS | 1047.50 | 0.30 | 0.30 | 0.00 |
| 5.00 | SSF (full) | 1024.00 | 416722.30 | 552694.68 | 1.00 |
| 10.00 | Inline DPI | 759.50 | 391058.26 | 525375.04 | 1.00 |
| 10.00 | Out-of-band IDS | 1032.50 | 0.30 | 0.30 | 0.00 |
| 10.00 | SSF (full) | 1014.50 | 391058.20 | 525375.04 | 1.00 |
| 20.00 | Inline DPI | 759.50 | 379117.41 | 511644.07 | 1.00 |
| 20.00 | Out-of-band IDS | 1033.00 | 0.30 | 0.30 | 0.00 |
| 20.00 | SSF (full) | 1015.00 | 379117.39 | 511644.07 | 1.00 |

### Commit gate (orders tainted by detected attacks, all Gbps and seeds)

| mode | tainted_det | released |
|---|---|---|
| SSF (full) | 1405 | 1102 |
| SSF (no gate) | 1405 | 1405 |

## Sensitivity: fixed per-packet inspection cost

Same runs (1 seed, no flood) with 0.5 us added to every packet's inspection time (about a 2 Mpps engine limit). This is an assumed value, not a measured engine.

| capture | gbps | inline_p99 | ssf_p99 | thm1_viol | thm2_holds |
|---|---|---|---|---|---|
| cme_cash_open_60s_pkt0.5us | 1.000 | 33012.250 | 33012.250 | 0 | True |
| cme_cash_open_60s_pkt0.5us | 2.000 | 304.846 | 304.846 | 0 | True |
| cme_cash_open_60s_pkt0.5us | 5.000 | 6.144 | 0.300 | 0 | True |
| cme_cash_open_60s_pkt0.5us | 10.000 | 3.980 | 0.300 | 0 | True |
| nasdaq_open_60s_pkt0.5us | 1.000 | 15.263 | 0.300 | 0 | True |
| nasdaq_open_60s_pkt0.5us | 2.000 | 8.340 | 0.300 | 0 | True |
| nasdaq_open_60s_pkt0.5us | 5.000 | 4.716 | 0.300 | 0 | True |
| nasdaq_open_60s_pkt0.5us | 10.000 | 3.508 | 0.300 | 0 | True |
