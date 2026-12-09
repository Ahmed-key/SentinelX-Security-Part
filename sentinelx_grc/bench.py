"""Scoring speed on SYNTHETIC data, measured on the machine that runs it.

    python -m sentinelx_grc.bench --out docs/grc/benchmark.json

The numbers are timings of this code on random data. They say nothing about detection quality.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import platform
import statistics
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import risk


def synthetic_incidents(n: int, seed: int = 7, mapping: dict | None = None) -> pd.DataFrame:
    mapping = mapping or risk.load_mapping()
    families = [k for k in mapping if not k.startswith("_") and k not in ("OtherAttack", "Unknown_Anomaly")]
    rng = np.random.default_rng(seed)
    return pd.DataFrame({"family": rng.choice(families, size=n), "noisy_or": rng.random(n)})


def run(sizes: tuple[int, ...] = (100_000, 1_000_000), repeats: int = 3, seed: int = 7) -> dict:
    mapping = risk.load_mapping()
    results = []
    for n in sizes:
        frame = synthetic_incidents(n, seed, mapping)
        times = []
        for _ in range(repeats):
            start = time.perf_counter()
            risk.score_incidents(frame, mapping=mapping)
            times.append(time.perf_counter() - start)
        median = statistics.median(times)
        results.append({"rows": n, "median_seconds": round(median, 4), "runs_seconds": [round(t, 4) for t in times],
                        "rows_per_second": int(n / median) if median > 0 else None})
    return {"label": "SYNTHETIC random data; timing only, not a detection result",
            "measured_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "machine": {"python": platform.python_version(), "platform": platform.platform(),
                        "processor": platform.processor() or "unknown", "pandas": pd.__version__,
                        "numpy": np.__version__},
            "repeats": repeats, "seed": seed, "results": results}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", default="100000,1000000", help="comma separated row counts")
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--out", help="write the JSON result here")
    args = ap.parse_args(argv)
    sizes = tuple(int(x) for x in args.sizes.split(",") if x.strip())
    data = run(sizes, args.repeats)
    for r in data["results"]:
        print(f"{r['rows']:>10,} rows: median {r['median_seconds']:.3f} s ({r['rows_per_second']:,} rows/s)")
    if args.out:
        Path(args.out).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())