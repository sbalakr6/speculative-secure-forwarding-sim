# Running the full 10-minute replays on your own machine

Optional. The reported 600 s results were produced on the Perplexity Computer cloud VM (see README). Use this guide only to reproduce them independently on another machine.

This guide re-runs the five captures that were previously limited to their busiest 60 s (CME cash open, Nasdaq, NYSE, Eurex, IEX) over the full 600 s of each Databento sample file. It uses the same throughput grid, 2 seeds and 2 attacks per second as the 60 s runs, plus the 1 s flood scenario, so the results can be compared directly. The CME Sunday capture already ran over its full 600 s and is not repeated.

Tested end to end on Linux. Written for Windows 11 (for example a GMKtec NucBox K2 with a Ryzen 7 7735HS and 32 GB RAM), and it also works on macOS and Linux.

## What it needs

- About 12 GB of free disk for the five downloaded PCAPs and their metadata, in `data_local/`
- RAM: about 3 GB per capture running at once, and up to about 7 GB for CME cash open (33M packets). With 32 GB, all five can run in parallel.
- Time: several hours, mostly the CME cash-open case. On the 2-vCPU cloud VM used so far, one Nasdaq configuration over 600 s (15.8M packets, one throughput, one seed, no flood) took 538 s. The full CME case would take about 5 h there. A Ryzen 7 7735HS is probably faster per core, but this has not been measured.

## Windows 11 steps (PowerShell)

```powershell
# 1. Tools (skip what you already have)
winget install -e --id Python.Python.3.12
winget install -e --id Git.Git
winget install -e --id GitHub.cli
# open a NEW PowerShell window after installing, then:
gh auth login

# 2. Get the code (private repo)
cd $HOME
gh repo clone sbalakr6/speculative-secure-forwarding-sim
cd speculative-secure-forwarding-sim
git pull

# 3. Python environment
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements.txt

# 4. Keep the PC awake while plugged in (restore later with a value such as 30)
powercfg /change standby-timeout-ac 0

# 5. Optional smoke test (about 10-15 min, mostly the Nasdaq download and extraction)
python -m experiments.run_full_local --only nasdaq --quick

# 6. Full run: downloads, extracts and simulates all five captures
python -m experiments.run_full_local
```

To stop and resume, press Ctrl+C. Downloads and metadata files already in `data_local/` are reused, but a capture whose simulation was interrupted starts again from the beginning. To run one capture at a time, use `--only cme_cash_open,nasdaq` (names: `cme_cash_open`, `nasdaq`, `nyse`, `eurex`, `iex`). To limit parallel jobs, use `--jobs 2`.

## What to send back

When it finishes, it prints `wrote ...\results\full600_results.zip`. Send that zip file back. It holds only aggregate data:

- `results/real/*_600s_summary.csv` and `*_600s_attacks.csv`
- one log per capture
- `results/real/full600_machine.json`: the CPU, core count, RAM, Windows build, Python, NumPy and pandas versions, and the time each step took. The paper's test-environment section will use these details.

Do not send or commit `data_local/`. It holds the Databento PCAPs and the per-packet metadata.

## Why the machine does not change the results

Inspection, enforcement and compensation times are modeled, so latencies are computed from the captured timestamps, not measured on the host. A faster machine finishes sooner but should give the same numbers for the same seeds (small differences can come from different NumPy versions). The machine is reported for reproducibility and runtime only. Measured hardware timing is a separate experiment (the planned testbed in Section 7.2 of the paper).
