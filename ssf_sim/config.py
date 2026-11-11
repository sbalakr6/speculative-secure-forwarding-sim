"""Simulation parameters. All times are in microseconds (us), rates in messages per microsecond."""
from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class AttackClass:
    name: str
    k: int          # malicious packets the detector needs before a flow-level verdict
    n_pkts: int     # malicious packets the attacker sends
    gap_us: float   # inter-packet gap of the attack


DEFAULT_ATTACKS = (
    AttackClass("malformed", k=1, n_pkts=3, gap_us=1.0),
    AttackClass("poison", k=3, n_pkts=10, gap_us=2.0),
    AttackClass("seq_manip", k=5, n_pkts=15, gap_us=5.0),
    AttackClass("low_slow", k=20, n_pkts=30, gap_us=200.0),
)


@dataclass(frozen=True)
class Params:
    # --- run ---
    duration_us: float = 100_000.0          # 100 ms per run
    seed: int = 0

    # --- benign market-data traffic (bursty MMPP) ---
    n_channels: int = 8
    rate: float = 0.6                       # mean aggregate msgs/us (0.6 = 600k msg/s)
    burst_factor: float = 2.0               # rate multiplier during bursts
    burst_mean_us: float = 200.0
    calm_mean_us: float = 2_000.0

    # --- data plane ---
    fast_path_us: float = 0.30              # cut-through forwarding latency
    aodpi_classify_us: float = 0.20         # extra classification cost on AODPI bypass path
    aodpi_spoof_success: float = 0.5        # prob. an attack is classified "trusted" by AODPI

    # --- inspection pipeline (rate-latency server) ---
    R: float = 1.6                          # inspection capacity, msgs/us
    T_pipe_us: float = 1.5                  # fixed pipeline latency T
    inspect_gbps: float = 0.0               # if > 0, service time = frame bytes * 8 / throughput
                                            # (used for real PCAP replay; R is then ignored)
    inspect_pkt_us: float = 0.0             # fixed per-packet inspection cost added to byte time
    attack_len: int = 200                   # synthetic attack frame size (bytes)
    flood_len: int = 1000                   # synthetic flood frame size (bytes)
    default_len: int = 625                  # synthetic benign frame size (bytes)
    detect_prob: float = 0.97               # prob. the detector catches an attack at its k-th packet
    fp_prob: float = 2e-6                   # per-benign-packet false-positive probability

    # --- containment ---
    T_dec_us: float = 0.5
    T_enf_us: tuple = (2.0, 5.0)            # uniform range: install drop rule
    T_cmp_us: tuple = (50.0, 500.0)         # uniform range: session kill / cancel ack / resync

    # --- SSF ---
    guard_us: float = 20.0                  # backlog guard threshold Theta (workload, us)
    settle_us: float = 0.0                  # extra commit-gate settle delay delta

    # --- strategy / orders ---
    order_prob: float = 0.02                # prob. a consumed message triggers an order
    compute_us: tuple = (1.0, 6.0)          # uniform strategy compute time C

    # --- attacks ---
    n_attacks: int = 24
    attacks: tuple = field(default=DEFAULT_ATTACKS)

    # --- flood (inspection-flooding attack) ---
    flood_rate: float = 0.0                 # extra msgs/us during the flood window
    flood_window_us: tuple = (20_000.0, 40_000.0)

    def with_(self, **kw):
        return replace(self, **kw)
