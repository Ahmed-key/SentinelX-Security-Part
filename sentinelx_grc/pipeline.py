"""Command line bridge: per-flow model output -> incident table with a PREDICTED family.

    python -m sentinelx_grc.pipeline --flows flows.csv --out incidents.csv
    python -m sentinelx_grc.pipeline --flows flows.csv --incidents their_incidents.csv --out merged.csv

Input `flows.csv` (one row per flow, written by the AI side's model step):
    src_ip, timestamp, score, proba_<Class> for every class including the benign one (e.g. proba_BENIGN, proba_DoS)
    `score` is the attack probability that goes into the noisy-OR. Which score that is (raw or calibrated) is the
    AI side's decision; this tool only uses what it is given.

Without --incidents the windows are built here (same grouping and noisy-OR rule as the team's `build_windows`:
floor the timestamp to the window, group by source IP, 1 - exp(sum(log1p(-p))) over scores at or above the floor).
With --incidents the team's own table is kept as it is and only the predicted family columns are added.

This is an OFFLINE tool for the team's own data, run from a command line. It is not the upload path: the web panel
keeps its own limits (limits.py). It still refuses non-CSV names and binary content, reads only the columns it needs,
neutralises spreadsheet formulas in what it writes, and does not overwrite a file unless --force is given.
"""
from __future__ import annotations

import argparse
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

from . import family, sanitize

PROBA_PREFIX = "proba_"
_BAD_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"%PDF", b"MZ", b"\x7fELF", b"Rar!")


class PipelineError(ValueError):
    """A problem with the input that the person running the tool can fix; the message is safe to print."""


def _check_csv_path(path: Path, what: str) -> None:
    if path.suffix.lower() != ".csv":
        raise PipelineError(f"{what} must be a .csv file")
    if not path.is_file():
        raise PipelineError(f"{what} not found: {path.name}")
    with path.open("rb") as handle:
        head = handle.read(4096)
    if not head:
        raise PipelineError(f"{what} is empty")
    if head.startswith(_BAD_MAGIC) or b"\x00" in head:
        raise PipelineError(f"{what} is not plain text CSV (archive, binary or executable content)")


_SLASH_DATE = r"^\s*\d{1,2}/\d{1,2}/\d{2,4}"


def _to_utc_naive(series: pd.Series, column: str) -> pd.Series:
    textual = pd.api.types.is_string_dtype(series) or pd.api.types.is_object_dtype(series)
    if textual and series.astype("string").str.match(_SLASH_DATE).fillna(False).any():
        raise PipelineError(
            f"column '{column}' has slash dates such as 03/07/2017 12:52:14. Day-first or month-first, and a "
            "12-hour clock without AM/PM, can not be told apart here. Use the repaired timestamps from the "
            "dataset loader (ISO format), not the raw CIC-IDS2017 column")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)     # pandas "could not infer format" is not useful here
            parsed = pd.to_datetime(series, utc=True, errors="raise", format="ISO8601")
    except (ValueError, TypeError) as exc:
        raise PipelineError(f"column '{column}' has values that are not timestamps") from exc
    return parsed.dt.tz_localize(None)


def read_flows(path: str | Path, *, score_col: str = "score", key: str = "src_ip",
               ts_col: str = "timestamp") -> tuple[pd.DataFrame, np.ndarray, list[str]]:
    """Read only the needed columns. Returns (flows, probability matrix, class names)."""
    path = Path(path)
    _check_csv_path(path, "flows file")
    header = pd.read_csv(path, nrows=0, encoding="utf-8-sig").columns.tolist()
    proba_cols = [c for c in header if c.startswith(PROBA_PREFIX)]
    for col in (key, ts_col, score_col):
        if col not in header:
            raise PipelineError(f"flows file has no column '{col}'")
    if len(proba_cols) < 2:
        raise PipelineError(f"need at least two '{PROBA_PREFIX}<Class>' columns (the benign class and one attack class)")
    df = pd.read_csv(path, usecols=[key, ts_col, score_col, *proba_cols], encoding="utf-8-sig")
    if df.empty:
        raise PipelineError("flows file has a header but no rows")
    df[ts_col] = _to_utc_naive(df[ts_col], ts_col)
    df[key] = df[key].astype("string")
    if df[key].isna().any():
        raise PipelineError(f"column '{key}' has empty values")
    try:
        mat = df[proba_cols].apply(pd.to_numeric, errors="raise").to_numpy(dtype="float64")
        df[score_col] = pd.to_numeric(df[score_col], errors="raise")
    except (ValueError, TypeError) as exc:
        raise PipelineError("score and proba_ columns must be numeric") from exc
    return df[[key, ts_col, score_col]], mat, [c[len(PROBA_PREFIX):] for c in proba_cols]


def build_windows(flows: pd.DataFrame, *, score_col: str, key: str = "src_ip", ts_col: str = "timestamp",
                  window: str = "5min", floor: float = 0.05) -> pd.DataFrame:
    """n_flows and noisy_or per (key, window_start). Scores below `floor` are ignored, as in the team's rule."""
    s = pd.to_numeric(flows[score_col]).to_numpy(dtype="float64")
    if not np.isfinite(s).all() or (s < 0).any() or (s > 1).any():
        raise PipelineError(f"'{score_col}' must be numeric in [0, 1] with no gaps")
    frame = pd.DataFrame({
        key: flows[key].to_numpy(),
        "window_start": pd.to_datetime(flows[ts_col]).dt.floor(window).to_numpy(),
        "_lq": np.log1p(-np.clip(np.where(s >= floor, s, 0.0), 0.0, 1.0 - 1e-12)),
    })
    out = frame.groupby([key, "window_start"], sort=False).agg(n_flows=("_lq", "size"), _lq=("_lq", "sum")).reset_index()
    out["noisy_or"] = 1.0 - np.exp(out.pop("_lq"))
    return out


def run(flows_path: str | Path, out_path: str | Path, *, incidents_path: str | Path | None = None,
        benign_label: str = "BENIGN", score_col: str = "score", key: str = "src_ip", ts_col: str = "timestamp",
        window: str = "5min", floor: float = 0.05, min_confidence: float | None = None,
        force: bool = False) -> pd.DataFrame:
    out_path = Path(out_path)
    if out_path.suffix.lower() != ".csv":
        raise PipelineError("output must be a .csv file")
    if out_path.exists() and not force:
        raise PipelineError(f"{out_path.name} already exists; use --force to overwrite")
    flows, proba, classes = read_flows(flows_path, score_col=score_col, key=key, ts_col=ts_col)
    try:
        preds = family.predict_families(flows, proba, classes, score_col=score_col, benign_label=benign_label,
                                        key=key, ts_col=ts_col, window=window, floor=floor,
                                        min_confidence=min_confidence, with_probs=False)
    except ValueError as exc:
        raise PipelineError(str(exc)) from exc
    if incidents_path is None:
        windows = build_windows(flows, score_col=score_col, key=key, ts_col=ts_col, window=window, floor=floor)
    else:
        inc = Path(incidents_path)
        _check_csv_path(inc, "incidents file")
        windows = pd.read_csv(inc, encoding="utf-8-sig")
        if "window_start" not in windows.columns or key not in windows.columns:
            raise PipelineError(f"incidents file needs the columns '{key}' and 'window_start'")
        windows["window_start"] = _to_utc_naive(windows["window_start"], "window_start")
        windows[key] = windows[key].astype("string")
        windows = windows.drop(columns=[c for c in ("predicted_family", "family_confidence") if c in windows.columns])
    try:
        merged = family.attach_predictions(windows, preds, key=key)
    except ValueError as exc:
        raise PipelineError(str(exc)) from exc
    merged["window_start"] = merged["window_start"].dt.strftime("%Y-%m-%d %H:%M:%S")
    sanitize.sanitize_dataframe(merged).to_csv(out_path, index=False, encoding="utf-8", lineterminator="\n")
    return merged


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Per-flow model output -> incident table with predicted_family")
    ap.add_argument("--flows", required=True, help="flows CSV: src_ip, timestamp, score, proba_<Class> columns")
    ap.add_argument("--out", required=True, help="output incidents CSV")
    ap.add_argument("--incidents", help="the AI side's incidents CSV: keep it and only add predicted_family")
    ap.add_argument("--benign-label", default="BENIGN")
    ap.add_argument("--score-col", default="score")
    ap.add_argument("--window", default="5min")
    ap.add_argument("--floor", type=float, default=0.05)
    ap.add_argument("--min-confidence", type=float, default=None)
    ap.add_argument("--force", action="store_true", help="overwrite the output file if it exists")
    a = ap.parse_args(argv)
    try:
        df = run(a.flows, a.out, incidents_path=a.incidents, benign_label=a.benign_label, score_col=a.score_col,
                 window=a.window, floor=a.floor, min_confidence=a.min_confidence, force=a.force)
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {Path(a.out).name}: {len(df)} windows; predicted_family counts: "
          f"{df['predicted_family'].value_counts().to_dict()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())