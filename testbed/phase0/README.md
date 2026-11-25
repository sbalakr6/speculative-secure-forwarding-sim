# SSF Phase 0 Testbed: single-host software prototype

Phase 0 runs the SSF mechanisms as real software on one Linux machine: real packets, a real inspection engine (Suricata), real drop rules, and a real commit gate. Real exchange traffic from a Databento sample capture is replayed at its original timing. Every component is in the forwarding loop and every latency is measured, not modeled.

It needs no extra hardware. Target host: GMKtec NucBox K2 (AMD Ryzen 7 7735HS, 8 cores / 16 threads, 32 GB DDR5).

## What Phase 0 can and cannot claim

| Phase 0 measures (real software, measured) | Phase 0 does not measure |
|---|---|
| Containment works end to end: alert, then drop rule, then no further attack frames delivered | Wire, NIC or switch latency (packets never leave the host) |
| Detection lag of a real IDS (Suricata) on real exchange traffic timing | Line-rate behavior at 10/25 GbE (needs Phase 1 hardware) |
| Enforcement time to install a Linux tc drop rule | Hardware timestamp accuracy (timestamps are kernel software timestamps) |
| Speculative path vs inline IPS path latency in software (tc redirect vs Suricata inline) | Detector accuracy on real attacks (attacks carry a synthetic marker) |
| Commit-gate trade-off: hold time vs tainted orders blocked | Behavior with live venue sessions |

Suggested wording in the paper: "a single-host software prototype on a commodity mini PC (GMKtec NucBox K2), replaying Databento captures at original timing through Linux network namespaces, with Suricata 8 as the off-path inspection engine". Avoid calling it a hardware testbed.

## Topology

Everything runs in one host, isolated in four Linux network namespaces joined by veth pairs:

```
 ssf-rep              ssf-dut (device under test)                    ssf-cons
 tcpreplay  [rep0]---[dut_in] --tc redirect--> [dut_out]---[cons0]   gate.py (commit gate + mock order gateway)
 tcpdump                 |  tc mirror                                tcpdump
 (send ts)               v                                           (receive ts)
                     [dut_mir]
                         |
                      [ids0]  ssf-ids: Suricata (off-path IDS) --EVE alerts--> controller.py (in ssf-dut)
                                                                     |-> tc flower drop rule on dut_in (revocation)
                                                                     '-> invalidation message to gate.py (compensation)
```

Modes (`run_phase0.sh MODE`):

| Mode | Forwarding path | Inspection | Containment | Gate |
|---|---|---|---|---|
| `baseline` | tc redirect | none | none | off |
| `inline` | Suricata AF_PACKET IPS bridge (`copy-mode: ips`) | inline, on the path | Suricata `drop` rule | off |
| `ssf` | tc redirect + tc mirror | off-path Suricata on the mirror | controller installs a tc drop | time-based hold `HOLD_US` |
| `ssf-nogate` | as `ssf` | as `ssf` | as `ssf` | off (out-of-band IDS with blocking) |

The mirror and redirect use the tc `mirred` action ([tc-mirred(8)](https://manpages.ubuntu.com/manpages/noble/man8/tc-mirred.8.html)). The inline mode uses Suricata's AF_PACKET IPS mode, which copies packets between two interfaces with no iptables or nftables rules ([Suricata docs](https://docs.suricata.io/en/latest/ips/setting-up-ipsinline-for-linux.html)).

## Step by step on the GMKtec K2

### 1. Operating system

Install Ubuntu 24.04 LTS (or later) natively. To keep Windows 11, either install Ubuntu on a fast external USB 3.2 SSD, or shrink the Windows partition and dual-boot from the internal NVMe. Then pick the drive from the firmware boot menu. WSL2 is not suitable, because its virtualized network and kernel change the timing you are trying to measure.

Optional BIOS settings for steadier timing: set the power mode to performance and disable deep C-states, if your BIOS exposes them.

### 2. Get the code and install the tools

```bash
sudo apt-get install -y git
git clone https://github.com/sbalakr6/speculative-secure-forwarding-sim.git
cd speculative-secure-forwarding-sim/testbed/phase0
sudo ./install.sh          # Suricata, tcpreplay, tcpdump, iproute2, ethtool, Python zstandard
```

### 2a. Check the host

```bash
sudo ./check_host.sh | tee host_$(hostname).txt
```

Every line under "Kernel features" and "Tools" should be `[OK]`. The report also lists CPU, RAM, network ports, link speed, driver and whether each port has hardware receive timestamps (needed later for Phase 1).

### 3. Get one real capture

Nasdaq TotalView-ITCH, 22 Aug 2023, 13:30 to 13:40 UTC (US open), 497 MB:

```bash
mkdir -p ~/ssf-data && cd ~/ssf-data
curl -O https://sample-pcaps-dl.databento.com/xnas/20230822/ny4-xnas-tvitch-a-20230822T133000.pcap.zst
```

Raw captures stay outside the repository. Do not commit them.

### 4. Build the replay file (real traffic + marked attack episodes)

```bash
cd ~/speculative-secure-forwarding-sim/testbed/phase0
python3 make_traffic.py ~/ssf-data/ny4-xnas-tvitch-a-20230822T133000.pcap.zst \
    --offset 0 --duration 60 --episodes 100 --out ~/ssf-data/nasdaq60
```

This writes `nasdaq60.pcap` (unchanged benign frames plus attack frames), `nasdaq60_truth.csv` (ground truth) and `nasdaq60_meta.json`. Each attack episode is 5 frames, 50 µs apart, from its own source IP, carrying the marker `SSF-PHASE0-ATTACK` that the Suricata rule detects. VLAN tags are stripped so the tc drop rules can match plain IPv4.

### 5. Smoke test (about 2 minutes)

```bash
python3 make_traffic.py ~/ssf-data/ny4-xnas-tvitch-a-20230822T133000.pcap.zst --duration 10 --episodes 20 --out ~/ssf-data/smoke
sudo ./run_phase0.sh ssf ~/ssf-data/smoke
```

Check the printed table:
- Every episode is detected.
- `Leaks after enforce` is 0.
- `Benign lost` is 0 or close to it.
- The `tcpdump_*.txt` files show 0 packets dropped by kernel.

### 6. Full experiment matrix

```bash
sudo REPS=3 ./run_matrix.sh ~/ssf-data/nasdaq60                      # 4 modes x 3 reps, about 15 minutes
sudo MODES=ssf HOLDS="500 1000 2000 5000 10000" REPS=3 ./run_matrix.sh ~/ssf-data/nasdaq60   # gate sweep
sudo SPEED=2 REPS=3 ./run_matrix.sh ~/ssf-data/nasdaq60              # 2x real rate (stress)
```

Each run writes `runs/.../<timestamp>-<mode>/` with:
- `summary.json`, `episodes.csv` and `machine.txt`
- the raw `rep.pcap` and `cons.pcap` captures, which are ignored by git and must not be committed

`COMPARE.md` holds the table across runs. Commit only `summary.json`, `episodes.csv`, `COMPARE.md` and `machine.txt`.

### 7. Repeat on other venues (optional)

The same steps work for the CME, NYSE, Eurex and IEX sample files listed in `experiments/run_full_local.py`. CME, NYSE and Eurex bursts are much higher. Start with `--duration 10` and check capture drops.

## Measured quantities

| Quantity | Definition | Paper symbol |
|---|---|---|
| Benign one-way latency | cons0 receive timestamp minus rep0 send timestamp (same kernel clock), per frame | forwarding delay |
| Detection lag | controller receives the alert, minus the first attack frame sent | \( T_{det} \) (plus inspection delay) |
| IDS-to-controller lag | controller receives the alert, minus the time Suricata saw the mirrored frame | inspection + alert delay |
| Enforcement time | tc rule installed, minus the alert received | \( T_{enf} \) |
| Exposure window | last attack frame delivered, minus the first sent | \( W_f \) |
| Leaks after enforce | attack frames sent after the rule was installed but still delivered (must be 0) | containment correctness |
| Bound check | count of episodes with \( W_f > \) (containment time + max benign path delay) | empirical Theorem 1 check |
| Tainted orders released / blocked | orders derived from attack frames that left the gate before or after invalidation | Theorem 3 trade-off |

## Tuning knobs

| Variable | Default | Effect |
|---|---|---|
| `SPEED` | 1 | tcpreplay multiplier (1 = original exchange timing) |
| `HOLD_US` | 2000 | commit-gate hold. Set it from the measured detection plus enforcement lag; this is the Delta of Theorem 2 for this pipeline |
| `IDS_TPACKET` | v3 | `v3` block capture: no drops, but up to `BLOCK_TIMEOUT_MS` added detection delay. `v2` per-packet capture: lowest delay, but drops if Suricata falls behind |
| `BLOCK_TIMEOUT_MS` | 1 | v3 block timeout |
| `IDS_THREADS` | 2 | Suricata workers |
| `CPU_*` | see script | taskset pinning so replayer, Suricata, gate and captures do not share cores |

## Known Phase 0 simplifications

- **Gate:** time-based. Orders are held for a fixed Delta rather than released against a per-packet verdict watermark. Suricata emits alerts, not per-packet "clean" verdicts, so a watermark gate needs a custom inspector (Phase 1).
- **Backlog guard:** not implemented. Floods above Suricata capacity are not switched to inline automatically (Phase 1).
- **Enforcement:** runs `tc` as a subprocess, which costs process start-up time (typically milliseconds; the run measures it). A persistent netlink or eBPF map update would be faster and is a Phase 1 item. Report the measured value either way.
- **Attacks:** marker-based. This tests containment mechanics, not detection quality.
- **Timestamps:** kernel software timestamps on veth. They are valid for comparing modes on the same host, not for absolute wire latency.

## Validation already done (Perplexity Computer cloud sandbox, functional only)

These checks verified that the tools work. They are not Phase 0 results.

- `make_traffic.py` on the real Nasdaq capture: a 20 s window gave 1,288,799 frames (mean 64,440 pps, peak 345,000 pps over 1 ms) plus 200 attack frames.
- Suricata 8.0.3 offline on that file: 200 of 200 attack frames alerted from 40 sources, with 0 alerts on benign frames.
- Live loopback smoke test (tcpreplay into `lo`, Suricata AF_PACKET IDS, controller in dry-run, gate): all 20 sources detected and invalidated, 0 leaks after enforcement. On the 2-vCPU sandbox, per-packet (v2) capture dropped about 95% of frames. Block (v3) capture dropped none, but detection was delayed by milliseconds. This is why `IDS_TPACKET` is a setting, and why it must be measured on the K2.
- The netns/veth/tc topology could not run there, because the sandbox kernel lacks veth, `cls_flower` and `act_mirred`. It runs on a stock Ubuntu kernel.
- `tests/test_phase0.py` checks the traffic builder and analyzer offline in CI.

## Troubleshooting

- `Error: Unknown device type` from `ip link add ... type veth`: the kernel lacks veth (some containers or VMs). Use a native Ubuntu install.
- `tc ... flower` or `mirred` errors: run `sudo modprobe cls_flower act_mirred`.
- Suricata exits at start: read `runs/.../suricata.out`. A common cause is a stale `/run/ssf-phase0/eve.sock`; delete it.
- Capture drops in `tcpdump_*.txt`: reduce `--duration`, pin CPUs, or lower `SPEED`.
- Clean up after an aborted run: `sudo ./topology.sh down`.
