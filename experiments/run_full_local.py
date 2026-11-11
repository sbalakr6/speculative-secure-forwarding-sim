"""Full 10-minute (600 s) replay of the five captures that were previously limited to their busiest 60 s.

Designed to run on the author's own machine (e.g. a GMKtec NucBox K2, Windows 11), but works on any
OS with Python 3.10+. One command does everything:

  python -m experiments.run_full_local                 # download, extract, run, package
  python -m experiments.run_full_local --jobs 4        # run up to 4 captures in parallel (default: auto)
  python -m experiments.run_full_local --only nasdaq   # one capture
  python -m experiments.run_full_local --quick         # smoke test: 1 seed, 1 throughput, no flood

Steps per capture:
  1. Download the public Databento sample PCAP into ./data_local (skipped if already present).
  2. Extract per-packet metadata (timestamp, length, channel, sequence) to an .npz (payloads discarded).
  3. Run experiments.run_real over the full 600 s with the same settings as the 60 s runs.
  4. Record machine details and wall-clock time per capture.

Outputs (aggregate only, safe to commit and share):
  results/real/<label>_summary.csv, <label>_attacks.csv
  results/real/full600_machine.json
  results/full600_results.zip   <- send this file back

Raw PCAPs and .npz metadata stay in ./data_local and must NOT be committed or shared.
"""
import argparse
import json
import os
import platform
import subprocess
import sys
import time
import urllib.request
import zipfile
from concurrent.futures import ProcessPoolExecutor, as_completed

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data_local")
RES = os.path.join(ROOT, "results", "real")
BASE = "https://sample-pcaps-dl.databento.com/"

# Same throughput grids, seeds and attack rate as the 60 s runs, so results are directly comparable.
CASES = {
    "cme_cash_open": dict(
        url=BASE + "glbx-all/20230717/dc3-glbx-ab-dedup-20230717T133000.pcap.zst",
        proto="mdp3", label="cme_cash_open_600s", gbps="0.5,1,2,5,10"),
    "nasdaq": dict(
        url=BASE + "xnas/20230822/ny4-xnas-tvitch-a-20230822T133000.pcap.zst",
        proto="moldudp64", label="nasdaq_open_600s", gbps="0.1,0.25,0.5,1,2,5,10"),
    "nyse": dict(
        url=BASE + "xnys/20230822/ny4-xnys-pillar-a-20230822T133000.pcap.zst",
        proto="pillar", label="nyse_open_600s", gbps="0.5,1,2,5,10"),
    "eurex": dict(
        url=BASE + "xeur/20250414/fr2-xeur-eobi-a-20250414T140000.pcap.zst",
        proto="eobi", label="eurex_eobi_600s", gbps="0.5,1,2,5,10,20"),
    "iex": dict(
        url=BASE + "iexg-deep/20230822/20230822_IEXTP1_DEEP1.0.pcap.gz",
        proto="iextp", label="iex_deep_600s", gbps="0.05,0.1,0.25,0.5,1,2,5,10",
        # full-day file: keep 13:30:00-13:40:00 UTC, the same 10 minutes as Nasdaq and NYSE
        start_ns=1692711000 * 10**9, end_ns=1692711600 * 10**9),
}


def machine_info():
    info = dict(platform=platform.platform(), machine=platform.machine(), processor=platform.processor(),
                python=platform.python_version(), node=platform.node(), logical_cpus=os.cpu_count())
    try:
        import numpy, pandas  # noqa: E401
        info.update(numpy=numpy.__version__, pandas=pandas.__version__)
    except Exception:
        pass
    try:
        if sys.platform == "win32":
            ps = ("$c=Get-CimInstance Win32_Processor; $m=Get-CimInstance Win32_ComputerSystem; "
                  "$o=Get-CimInstance Win32_OperatingSystem; "
                  "[pscustomobject]@{cpu=$c.Name; cores=$c.NumberOfCores; threads=$c.NumberOfLogicalProcessors; "
                  "max_mhz=$c.MaxClockSpeed; ram_gb=[math]::Round($m.TotalPhysicalMemory/1GB,1); "
                  "maker=$m.Manufacturer; model=$m.Model; os=$o.Caption; build=$o.BuildNumber} | ConvertTo-Json")
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60)
            info.update(json.loads(out.stdout))
        elif sys.platform.startswith("linux"):
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if line.startswith("model name"):
                        info["cpu"] = line.split(":", 1)[1].strip(); break
            with open("/proc/meminfo") as f:
                info["ram_gb"] = round(int(f.readline().split()[1]) / 1024**2, 1)
        elif sys.platform == "darwin":
            info["cpu"] = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip()
    except Exception as e:  # machine details are best effort
        info["probe_error"] = str(e)
    return info


def download(url, dst):
    if os.path.exists(dst) and os.path.getsize(dst) > 0:
        print(f"[have] {os.path.basename(dst)}", flush=True)
        return
    tmp = dst + ".part"
    print(f"[get ] {url}", flush=True)
    with urllib.request.urlopen(url) as r, open(tmp, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        done, last = 0, time.time()
        while True:
            b = r.read(8 << 20)
            if not b:
                break
            f.write(b); done += len(b)
            if time.time() - last > 15:
                pct = f"{100 * done / total:.0f}%" if total else ""
                print(f"       {os.path.basename(dst)} {done / 1e9:.2f} GB {pct}", flush=True); last = time.time()
    os.replace(tmp, dst)


def extract(case, src, dst):
    if os.path.exists(dst):
        print(f"[have] {os.path.basename(dst)}", flush=True)
        return
    sys.path.insert(0, ROOT)
    import numpy as np
    from ssf_sim.pcap_loader import read_pcap
    kw = {k: case[k] for k in ("start_ns", "end_ns") if k in case}
    pk = read_pcap(src, proto=case["proto"], **kw)
    names = np.array([pk["channels"][i] for i in range(len(pk["channels"]))])
    np.savez_compressed(dst, ts_ns=pk["ts_ns"], chan=pk["chan"], seq=pk["seq"], length=pk["length"], names=names)
    print(f"[meta] {os.path.basename(dst)}: {pk['ts_ns'].size:,} packets", flush=True)


def run_case(name, quick):
    case = CASES[name]
    os.makedirs(DATA, exist_ok=True)
    src = os.path.join(DATA, os.path.basename(case["url"]))
    meta = os.path.join(DATA, f"{name}-meta.npz")
    t0 = time.time()
    download(case["url"], src)
    t1 = time.time()
    extract(case, src, meta)
    t2 = time.time()
    label = case["label"] + ("_quick" if quick else "")
    cmd = [sys.executable, "-m", "experiments.run_real", "--meta", meta, "--label", label,
           "--seeds", "1" if quick else "2", "--attacks_per_s", "2",
           "--gbps", "1" if quick else case["gbps"]]
    if quick:
        cmd.append("--no_flood")
    log = os.path.join(RES, f"{label}.log")
    with open(log, "w") as f:
        rc = subprocess.run(cmd, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT).returncode
    t3 = time.time()
    return dict(case=name, label=label, returncode=rc, download_s=round(t1 - t0, 1),
                extract_s=round(t2 - t1, 1), simulate_s=round(t3 - t2, 1), log=os.path.relpath(log, ROOT))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="comma list of: " + ",".join(CASES))
    ap.add_argument("--jobs", type=int, default=0, help="parallel captures (default: min(5, RAM_GB/6, cores/2))")
    ap.add_argument("--quick", action="store_true")
    args = ap.parse_args()
    os.makedirs(RES, exist_ok=True)
    names = [n for n in (args.only.split(",") if args.only else CASES) if n]
    info = machine_info()
    jobs = args.jobs or max(1, min(len(names), int((info.get("ram_gb") or 16) // 6), (os.cpu_count() or 2) // 2))
    print(json.dumps(info, indent=1))
    print(f"running {names} with {jobs} parallel job(s)", flush=True)

    # downloads are sequential (bandwidth-bound); simulations run in parallel
    for n in names:
        download(CASES[n]["url"], os.path.join(DATA, os.path.basename(CASES[n]["url"])))

    runs, t0 = [], time.time()
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        futs = {ex.submit(run_case, n, args.quick): n for n in names}
        for fu in as_completed(futs):
            r = fu.result(); runs.append(r)
            print(f"[done] {r['case']}: rc={r['returncode']} simulate {r['simulate_s']} s", flush=True)
    info.update(runs=sorted(runs, key=lambda r: r["case"]), total_wall_s=round(time.time() - t0, 1),
                parallel_jobs=jobs, quick=args.quick)
    mpath = os.path.join(RES, "full600_machine.json" if not args.quick else "full600_machine_quick.json")
    with open(mpath, "w") as f:
        json.dump(info, f, indent=1)

    zpath = os.path.join(ROOT, "results", "full600_results.zip" if not args.quick else "full600_quick.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(mpath, os.path.relpath(mpath, ROOT))
        for r in runs:
            for suf in ("_summary.csv", "_attacks.csv", ".log"):
                p = os.path.join(RES, r["label"] + suf)
                if os.path.exists(p):
                    z.write(p, os.path.relpath(p, ROOT))
    bad = [r for r in runs if r["returncode"] != 0]
    print(f"\nwrote {zpath}" + (f"\nFAILED: {[r['case'] for r in bad]} (see logs)" if bad else "\nall cases finished"))


if __name__ == "__main__":
    main()
