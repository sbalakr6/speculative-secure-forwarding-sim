"""Extract packet metadata (timestamp, length, channel, MDP3 sequence) from a Databento PCAP.

  python -m experiments.extract_pcap data/glbx-sun.pcap.zst data/glbx-sun-meta.npz [mdp3|moldudp64|pillar|eobi|iextp]

Also prints feed statistics. Only metadata is kept; payloads are discarded.
"""
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ssf_sim.pcap_loader import read_pcap  # noqa: E402


def stats(ts_ns, length, chan, seq):
    t = (ts_ns - ts_ns[0]) / 1e3
    out = dict(packets=int(t.size), span_s=float(t[-1] / 1e6), channels=int(chan.max()) + 1,
               mean_pps=float(t.size / (t[-1] / 1e6)), mean_len=float(length.mean()),
               max_len=int(length.max()), mean_mbps=float(length.sum() * 8 / t[-1]))
    for w in (1, 10, 100, 1000):
        j = np.searchsorted(t, t + w)
        out[f"max_pkts_{w}us"] = int((j - np.arange(t.size)).max())
    return out


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    proto = sys.argv[3] if len(sys.argv) > 3 else "mdp3"
    pk = read_pcap(src, proto=proto)
    names = np.array([pk["channels"][i] for i in range(len(pk["channels"]))])
    np.savez_compressed(dst, ts_ns=pk["ts_ns"], chan=pk["chan"], seq=pk["seq"], length=pk["length"], names=names)
    for k, v in stats(pk["ts_ns"], pk["length"], pk["chan"], pk["seq"]).items():
        print(f"{k}: {v}")
