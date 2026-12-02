# SSF two-server testbed (Phase 1a, existing Intel X710 NICs)

Phase 1a runs the Phase 0 software (Suricata off-path IDS, containment controller, commit gate) on two bare-metal Dell servers joined by direct 10 GbE cables. Real Databento exchange traffic is replayed over real NICs and cables, and latency is measured with NIC hardware timestamps. No extra hardware is bought.

## Hardware

| | server-1 (traffic + consumer) | server-2 (device under test, DUT) |
|---|---|---|
| CPU / RAM | 2x Xeon Silver 4210, 40 threads, 184 GB | same |
| Test NIC | Intel X710 (i40e), 2 ports | same |
| Port 0 `eno1np0` | A0: replay out, probe TX | B0: in, tc forwarding, drop rules |
| Port 1 `eno2np1` | A1: consumer in, gate, probe RX, PTP master | B1: out, PTP slave |
| Management `eno3np2` | `<server-1 management IP>` | `<server-2 management IP>` |

```
 server-1                                               server-2 (DUT)
 tcpreplay ---> [A0 eno1np0] ====10G DAC====> [B0 eno1np0] --tc redirect--> [B1 eno2np1]
 probe TX (HW stamp)                               | tc mirror (ssf)               |
                                                   v                               |
                                         dut_mir -> ids0: Suricata (off-path)      |
                                                   |  EVE alert                    |
                                                   v                               |
                                         controller.py: tc flower drop on B0       |
                                                   |  UDP invalidation ------------+
 gate.py + tcpdump <--- [A1 eno2np1] <====10G DAC==================================+
 probe RX (HW stamp)        PTP master (ptp4l L2) <------------------------> PTP slave on B1
```

## Timing: why PTP-format probes

The X710 time-stamps only PTP event packets on receive; it has no "all packets" receive filter ([Intel](https://www.intel.com/content/www/us/en/support/articles/000054836/ethernet-products.html)). The testbed therefore uses the same trick as MoonGen ([MoonGen timestamping](http://scholzd.github.io/MoonGen/timestamping.html)): `probe.py` injects a small PTPv2 Sync message (UDP 319, PTP domain 99, clock identity `SSFPROBE`) every `PROBE_US` microseconds (default 1000) into the same forwarding path as the market data. The NIC stamps each probe on A0 transmit and A1 receive.

Each X710 port has its own PTP hardware clock (PHC 0 and PHC 1), so `clock.sh` locks both to server-1's system clock with `phc2sys`, runs PTP (ptp4l, layer 2, 16 Sync/s) from A1 to B1, and locks server-2's system clock to B1. Every run saves the servo offsets so the clock error is reported next to each number.

| Number in `summary.json` | Source | What it includes |
|---|---|---|
| `probe.probe_hw_us` | X710 hardware stamps, A0 TX to A1 RX | 2 cables, server-2 NIC, kernel tc / Suricata path on server-2 |
| `probe.dut_added_hw_us_*` | the above minus a calibration run (A0 cabled straight to A1) | what server-2 adds |
| `benign_latency_us` | server-1 kernel software stamps (tcpdump A0 out, A1 in) on every replayed frame | the above plus server-1 kernel TX/RX time |
| `attack.detect_us`, `enforce_us` | server-1 software stamps and server-2 controller clock (PTP-locked) | detection and enforcement, with `clock.phc2sys_B1` as error |
| `probe_hw_error_bound_ns_p99` | sum of A0 and A1 phc2sys p99 offsets | clock error of the hardware latency |

Probes measure the path latency seen at the probe instants; they are a sample, not every frame. Per-frame latency is the software column.

## One-time setup

1. Both servers: update the repo and install linuxptp.
   ```
   cd ~/speculative-secure-forwarding-sim && git pull
   sudo apt install -y linuxptp
   ```
2. server-1 to server-2 SSH and sudo without prompts (the run script drives server-2):
   ```
   # on server-1
   ssh-keygen -t ed25519            # accept defaults
   # add an SSH host alias so the scripts can reach server-2 as "server-2"
   printf 'Host server-2\n  HostName <server-2 management IP>\n  User <your user>\n' >> ~/.ssh/config
   ssh-copy-id server-2
   ssh server-2 true                # must not ask for a password
   # on server-2 (isolated lab machine only; remove after testing)
   echo "$USER ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/ssf-lab && sudo chmod 440 /etc/sudoers.d/ssf-lab
   ```
3. server-1: build the traffic file (only server-1 needs it).
   ```
   mkdir -p ~/ssf-data && cd ~/ssf-data
   wget https://sample-pcaps-dl.databento.com/xnas/20230822/ny4-xnas-tvitch-a-20230822T133000.pcap.zst
   python3 ~/speculative-secure-forwarding-sim/testbed/phase0/make_traffic.py \
     ny4-xnas-tvitch-a-20230822T133000.pcap.zst --duration 60 --episodes 50 --out ~/ssf-data/nasdaq60
   ```

Firewall: the gate on server-1 receives invalidations from server-2 over UDP 9999 on the A1-B1 link. If ufw
is active on server-1, allow only that flow:
```
sudo ufw allow in on eno2np1 from 192.0.2.6 to 192.0.2.5 port 9999 proto udp
```

## Each session (after a reboot)

```
# both servers
cd ~/speculative-secure-forwarding-sim/testbed/twohost
sudo ./prep_links.sh eno1np0 eno2np1
sudo ./tune.sh cpu           # or "nic"; settings are lost on reboot (see Host tuning)
# server-1
sudo ./clock.sh start        # waits until server-2 is SLAVE and every servo is below 1000 ns
# if it does not lock: sudo ./clock.sh diag
```

## Host tuning

BIOS (both servers): Logical Processor off, System Profile Custom, C States off, C1E off, CPU Power Management
Maximum Performance. On these servers the BIOS left C1E enabled and Linux kept the `schedutil` governor
(cores idled at 1.0 GHz), so `tune.sh` enforces the CPU settings at runtime:

| Level | What it does |
|---|---|
| `tune.sh cpu` | disables idle states with exit latency above 2 us (C1E, C6) and sets the `performance` governor |
| `tune.sh nic` | `cpu` plus irqbalance stopped and X710 interrupt moderation off (`rx-usecs 0 tx-usecs 0`, adaptive off) |
| `tune.sh restore` | undoes both |

Measure each level as its own step and use the same level for every mode in a comparison. `run_twohost.sh`
saves `tune.sh show` from both servers into each run (`tune_server1.txt`, `tune_server2.txt`).

## Runs (server-1)

```
cd ~/speculative-secure-forwarding-sim/testbed/twohost
sudo ./run_twohost.sh baseline ~/ssf-data/nasdaq60     # tc forwarding only
sudo ./run_twohost.sh ssf ~/ssf-data/nasdaq60          # speculative forwarding + off-path Suricata + gate
sudo ./run_twohost.sh ssf-nogate ~/ssf-data/nasdaq60   # same, gate disabled
sudo ./run_twohost.sh inline ~/ssf-data/nasdaq60       # Suricata inline IPS on the path
sudo REPS=3 ./run_matrix_twohost.sh ~/ssf-data/nasdaq60
sudo ./clock.sh stop                                   # at the end; re-enables NTP on server-2
```

Results are in `runs/<time>-<mode>/` (`summary.json`, `episodes.csv`, `run.log`, server-2 logs in `dut/`). `runs/` is not committed; it holds the raw captures. Only summaries and tables go into the paper repository.

## Multi-venue campaign (watermark gate)

`run_campaign.sh` runs every venue in one unattended pass: baseline, SSF (1-frame signature), SSF with the 5-frame signature (`ssf-phase0-k5.rules`) and inline, three runs each, plus Nasdaq at 2x and baseline runs with the B0 tap. Traffic directories (`~/ssf-data/nasdaq60wm`, `nyse60wm`, `cme60wm`, `iex60wm`, `eurex60wm`) contain a watermark beacon every 100 us. Start it detached and follow `CAMPAIGN.log`:

```
cd ~/speculative-secure-forwarding-sim/testbed/twohost
(set -m; nohup sudo ./run_campaign.sh > /tmp/campaign.out 2>&1 &)
tail -f runs/campaign-*/CAMPAIGN.log
```

Settings the campaign exports, and why:

- `RSS1=1`: one RX queue on B0 and A1, so frames keep wire order across flows. With several queues a beacon can overtake an attack frame and the watermark becomes unsafe.
- `IDS_THREADS=1 IDS_TPACKET=v2`: one off-path Suricata worker; TPACKET v3's 1 ms block timeout added 0.5-0.66 ms of detection lag.
- `IRQ_CPU=16` (B0 and A0 queue 0) and `IRQ_CPU_A1=18` (A1 queue 0 on its own core). Sharing one core for A0 transmit completions and A1 receive overflowed A1's ring on NYSE bursts. The softirq threads of both cores are reset at the end of each run, and `config.json` records `irq_cpu_a1`.
- `HOLD_US=2000`: the live gate enforces a 2 ms hold as a reference; `analyze_twohost.py` evaluates the watermark and hold policies from `gate_events.json`.

Each run's captures are compressed with zstd once its `summary.json` exists, so a full campaign fits on server-1's disk. `analyze_twohost.py --compare` builds `COMPARE.md` from `summary.json` alone, so it still works after compression. Copy `summary.json`, `config.json` and `traffic_meta.json` of each run into `results/twohost/summaries/`, then run `python3 experiments/collect_twohost.py` and `python3 experiments/make_campaign_fig.py`.

## Calibration (optional, recabling)

Move one DAC so server-1 A0 (`eno1np0`) connects straight to server-1 A1 (`eno2np1`), then:
```
sudo ./clock.sh local
sudo ./run_twohost.sh calib ~/ssf-data/nasdaq60
```
Put the cables back, `sudo ./clock.sh start`, and pass `--calib runs/<id>-calib` to `analyze_twohost.py` (or `CALIB=...` to the matrix script) to get the latency added by server-2.

## What to call it in the paper

"A two-server bare-metal testbed (2x Dell, Xeon Silver 4210, Intel X710 10 GbE, direct DAC links), replaying Databento captures at original timing, with one-way latency from NIC hardware timestamps on PTP-format probe packets." It is a real hardware testbed, but the DUT is a software data path (Linux tc and Suricata on a server), not a switch, FPGA or SmartNIC, and attacks carry a synthetic marker. State the probe interval and the clock error bound with every hardware latency number.
