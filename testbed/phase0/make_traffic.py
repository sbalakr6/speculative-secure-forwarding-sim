"""Build a Phase 0 replay file: a time window of a real Databento capture plus marked attack episodes.

  python3 make_traffic.py SRC.pcap.zst --offset 0 --duration 60 --episodes 50 --out run_traffic

Writes:
  run_traffic.pcap        benign frames (unchanged) + injected attack frames, nanosecond pcap
  run_traffic_truth.csv   one row per attack frame: episode, src_ip, seq_in_episode, ts_ns, key
  run_traffic_meta.json   window, counts, rates

Attack model (Phase 0): each episode is a short burst of UDP frames from its own source IP
(10.66.<e//250>.<e%250+1>), sent to the same multicast group/port as a real nearby packet and
carrying a real payload with the marker b"SSF-PHASE0-ATTACK" appended. Suricata detects the marker
(rule sid 9000001). This tests containment mechanics; it is not a realistic attack corpus.
"""
import argparse
import csv
import hashlib
import json
import os
import random
import struct

from pcapio import PcapWriter, iter_frames, udp_view

MARK = b"SSF-PHASE0-ATTACK"


def ip_csum(h):
    s = sum(struct.unpack("!10H", h[:20]))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def strip_vlan(frame):
    """Remove 802.1Q tags so the testbed's tc flower drop rules can match plain IPv4."""
    while len(frame) > 18 and frame[12:14] == b"\x81\x00":
        frame = frame[:12] + frame[16:]
    return frame


def frame_key(frame):
    return hashlib.blake2b(frame, digest_size=8).hexdigest()


def make_attack(template, src_ip, episode, k):
    v = udp_view(template)
    _src, _dst, _sport, dport, poff = v
    # Locate the IPv4 header after Ethernet and any 802.1Q tags.
    eth = 14
    while struct.unpack(">H", template[eth - 2:eth])[0] == 0x8100:
        eth += 4
    ip_off = eth
    ihl = (template[ip_off] & 0x0F) * 4
    payload = template[poff:] + MARK + struct.pack(">HH", episode, k)
    udp_len = 8 + len(payload)
    iph = bytearray(template[ip_off:ip_off + ihl])
    struct.pack_into(">H", iph, 2, ihl + udp_len)
    iph[12:16] = bytes(map(int, src_ip.split(".")))
    struct.pack_into(">H", iph, 10, 0)
    struct.pack_into(">H", iph, 10, ip_csum(bytes(iph)))
    udph = struct.pack(">HHHH", 40000 + episode % 20000, dport, udp_len, 0)
    eth_hdr = bytearray(template[:ip_off])
    eth_hdr[6:12] = bytes([0x02, 0x66, 0, 0, episode >> 8 & 0xFF, episode & 0xFF])
    return bytes(eth_hdr) + bytes(iph) + udph + payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--offset", type=float, default=0.0, help="seconds after the first packet")
    ap.add_argument("--duration", type=float, default=60.0)
    ap.add_argument("--episodes", type=int, default=50)
    ap.add_argument("--pkts-per-episode", type=int, default=5)
    ap.add_argument("--gap-us", type=float, default=50.0, help="spacing of frames inside an episode")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--keep-vlan", action="store_true", help="keep 802.1Q tags (default: strip)")
    ap.add_argument("--out", default="run_traffic")
    a = ap.parse_args()
    rnd = random.Random(a.seed)

    frames = []
    t0 = None
    for ts, fr in iter_frames(a.src):
        if t0 is None:
            t0 = ts
        if ts < t0 + int(a.offset * 1e9):
            continue
        if ts >= t0 + int((a.offset + a.duration) * 1e9):
            break
        if not a.keep_vlan:
            fr = strip_vlan(fr)
        if udp_view(fr) is None:
            continue
        frames.append((ts, fr))
    if not frames:
        raise SystemExit("no UDP frames in the selected window")
    w0, w1 = frames[0][0], frames[-1][0]

    # Episode start times uniformly over the window, leaving 1 s at the end to drain.
    span = max(1, w1 - w0 - 1_000_000_000)
    starts = sorted(w0 + rnd.randrange(span) for _ in range(a.episodes))
    ts_list = [t for t, _ in frames]
    import bisect
    attacks, truth = [], []
    for e, st in enumerate(starts):
        tmpl = frames[min(bisect.bisect_left(ts_list, st), len(frames) - 1)][1]
        sip = f"10.66.{e // 250}.{e % 250 + 1}"
        for k in range(a.pkts_per_episode):
            t = st + int(k * a.gap_us * 1000)
            fr = make_attack(tmpl, sip, e, k)
            attacks.append((t, fr))
            truth.append(dict(episode=e, src_ip=sip, k=k, ts_ns=t, key=frame_key(fr)))

    allf = sorted(frames + attacks, key=lambda x: x[0])
    w = PcapWriter(a.out + ".pcap")
    for t, fr in allf:
        w.write(t, fr)
    w.close()
    with open(a.out + "_truth.csv", "w", newline="") as f:
        cw = csv.DictWriter(f, fieldnames=list(truth[0].keys()))
        cw.writeheader()
        cw.writerows(truth)
    dur = (w1 - w0) / 1e9
    by_ms = {}
    for t, _ in frames:
        by_ms[t // 1_000_000] = by_ms.get(t // 1_000_000, 0) + 1
    meta = dict(source=os.path.basename(a.src), offset_s=a.offset, duration_s=round(dur, 3),
                benign_frames=len(frames), attack_frames=len(attacks), episodes=a.episodes,
                mean_pps=round(len(frames) / dur), peak_1ms_pps=max(by_ms.values()) * 1000,
                bytes=sum(len(f) for _, f in allf), seed=a.seed)
    with open(a.out + "_meta.json", "w") as f:
        json.dump(meta, f, indent=2)
    print(json.dumps(meta))


if __name__ == "__main__":
    main()
