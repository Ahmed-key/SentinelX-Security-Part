"""Synthetic incident table for demos and tests. PLUMBING CHECK ONLY: never quote these numbers.

The columns follow the team's incident table (`nids_core.incidents.build_windows`): one row per
(host, 5-minute window), `noisy_or` is the probability that the window holds an attack, and `family`
is empty for windows without a detected attack. Here `family` plays the role of the PREDICTED family.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

# family, number of windows, (low, high) of the attack probability, attacker hosts
_ATTACKS = (
    ("PortScan", 14, (0.55, 0.99), ["172.16.0.1"]),
    ("BruteForce", 16, (0.60, 1.00), ["172.16.0.1", "172.16.0.9"]),
    ("DoS", 9, (0.70, 1.00), ["172.16.0.1"]),
    ("DDoS", 7, (0.80, 1.00), ["172.16.0.1", "172.16.0.20"]),
    ("WebAttack", 8, (0.40, 0.95), ["172.16.0.1"]),
    ("Botnet", 6, (0.50, 0.92), ["192.168.10.15", "192.168.10.8"]),
    ("Infiltration", 2, (0.45, 0.85), ["192.168.10.25"]),
    ("Heartbleed", 1, (0.92, 0.99), ["172.16.0.1"]),
    ("Unknown_Anomaly", 5, (0.35, 0.80), ["192.168.10.50", "192.168.10.51"]),
    ("Exploits", 4, (0.62, 0.97), ["175.45.176.2"]),
)


def make_demo_incidents(n_benign: int = 500, seed: int = 7) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    start = pd.Timestamp("2017-07-05 09:00")
    rows = []
    hosts = [f"192.168.10.{i}" for i in range(2, 40)]
    for _ in range(n_benign):
        rows.append({"src_ip": rng.choice(hosts), "n_flows": int(rng.integers(1, 400)),
                     "noisy_or": float(rng.beta(1.2, 14)), "family": None,
                     "window_start": start + pd.Timedelta(minutes=5 * int(rng.integers(0, 96)))})
    for family, count, (lo, hi), attackers in _ATTACKS:
        for _ in range(count):
            rows.append({"src_ip": rng.choice(attackers), "n_flows": int(rng.integers(20, 5000)),
                         "noisy_or": float(rng.uniform(lo, hi)), "family": family,
                         "window_start": start + pd.Timedelta(minutes=5 * int(rng.integers(0, 96)))})
    df = pd.DataFrame(rows)
    return df.sort_values("window_start", kind="stable").reset_index(drop=True)