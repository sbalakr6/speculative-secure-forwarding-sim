"""Optional loader for replaying real Databento arrival timestamps.

The simulator only needs benign arrival times. Export any Databento schema (e.g. MBO or
MBP-1) to CSV with the official client and point this loader at the file:

    import databento as db
    store = db.DBNStore.from_file("glbx-mdp3-20250102.mbo.dbn.zst")
    store.to_csv("mbo.csv")

Then:

    from ssf_sim.databento_loader import load_arrivals
    arr = load_arrivals("mbo.csv", window_us=100_000)
    run(Params(duration_us=100_000), base_arrivals=arr)

No Databento data ships with this repository. Check your Databento license before
publishing traces or statistics derived from it.
"""
import numpy as np


def load_arrivals(path, ts_col="ts_recv", window_us=None, start_offset_us=0.0):
    import pandas as pd

    df = pd.read_csv(path, usecols=[ts_col])
    ts = pd.to_datetime(df[ts_col], utc=True, errors="coerce") if df[ts_col].dtype == object \
        else pd.to_datetime(df[ts_col], unit="ns", utc=True)
    ns = ts.astype("int64").to_numpy()
    us = (ns - ns.min()) / 1_000.0 - start_offset_us
    us = us[us >= 0]
    if window_us is not None:
        us = us[us < window_us]
    return np.sort(us)
