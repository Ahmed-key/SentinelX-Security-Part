"""Predicted attack family per (source IP, time window), from per-flow model output.

Why this exists: the team's `build_windows` fills `family` from GROUND TRUTH (the most common true family of the
attack flows). A serving path has no ground truth, so the family has to come from the model. This module turns
per-flow class probabilities into one predicted family per window, using the same window grouping as
`build_windows` (floor the timestamp to the window, group by source IP).

Method (a DECLARED design choice, not a measured result):
  1. Each flow gets a weight = its attack score, or 0 when the score is below `floor` (same idea as the noisy-OR
     floor: many tiny probabilities from a busy benign host must not decide the family).
  2. Per window, the attack-class probabilities of its flows are added up with those weights and normalised over the
     attack classes only (the benign class is left out). That gives a family distribution per window.
  3. The predicted family is the most probable one; `family_confidence` is its probability.
  4. A window with no weight at all (every flow below the floor) gets `Unknown_Anomaly` and no distribution.
  5. If `min_confidence` is set and the top probability is below it, the window is also `Unknown_Anomaly`, and the
     distribution is kept so the risk range can still show the worst case.

It does not import the team's code. It only needs a table of flows and a matrix of class probabilities.
"""
from __future__ import annotations

from collections.abc import Sequence

import numpy as np
import pandas as pd

UNKNOWN = "Unknown_Anomaly"


def _check_inputs(flows: pd.DataFrame, proba: np.ndarray, classes: Sequence[str], benign_label: str,
                  key: str, ts_col: str, score_col: str) -> np.ndarray:
    for col in (key, ts_col, score_col):
        if col not in flows.columns:
            raise ValueError(f"flows table has no column '{col}'")
    classes = list(classes)
    if len(set(classes)) != len(classes):
        raise ValueError("class names must be unique")
    if benign_label not in classes:
        raise ValueError(f"benign label '{benign_label}' is not in classes")
    if len(classes) < 2:
        raise ValueError("need the benign class and at least one attack class")
    p = np.asarray(proba, dtype="float64")
    if p.ndim != 2 or p.shape != (len(flows), len(classes)):
        raise ValueError(f"proba must have shape ({len(flows)}, {len(classes)}), got {p.shape}")
    if not np.isfinite(p).all():
        raise ValueError("proba has NaN or infinite values")
    if (p < 0).any() or (p > 1 + 1e-9).any():
        raise ValueError("proba has values outside [0, 1]")
    s = pd.to_numeric(flows[score_col], errors="coerce").to_numpy(dtype="float64")
    if not np.isfinite(s).all() or (s < 0).any() or (s > 1).any():
        raise ValueError(f"'{score_col}' must be numeric in [0, 1] with no gaps")
    return p


def predict_families(
    flows: pd.DataFrame,
    proba: np.ndarray,
    classes: Sequence[str],
    *,
    score_col: str,
    benign_label: str = "BENIGN",
    key: str = "src_ip",
    ts_col: str = "timestamp",
    window: str = "5min",
    floor: float = 0.05,
    min_confidence: float | None = None,
    with_probs: bool = True,
) -> pd.DataFrame:
    """One row per (key, window_start): predicted_family, family_confidence and, optionally, family_probs.

    `flows` and `proba` must be in the same row order. `classes` names the columns of `proba`.
    `score_col` is the per-flow attack probability (the same one used for the noisy-OR).
    The result can be merged into the `build_windows` table on [key, 'window_start'].
    """
    p = _check_inputs(flows, proba, classes, benign_label, key, ts_col, score_col)
    if min_confidence is not None and not 0.0 <= min_confidence <= 1.0:
        raise ValueError("min_confidence must be in [0, 1]")
    classes = list(classes)
    atk_idx = [i for i, c in enumerate(classes) if c != benign_label]
    atk_names = np.array([classes[i] for i in atk_idx], dtype=object)

    s = pd.to_numeric(flows[score_col]).to_numpy(dtype="float64")
    w = np.where(s >= floor, s, 0.0)
    weighted = p[:, atk_idx] * w[:, None]

    frame = pd.DataFrame(weighted, columns=range(len(atk_idx)))
    frame[key] = flows[key].to_numpy()
    frame["window_start"] = pd.to_datetime(flows[ts_col]).dt.floor(window).to_numpy()
    summed = frame.groupby([key, "window_start"], sort=False).sum()
    mat = summed.to_numpy(dtype="float64")
    total = mat.sum(axis=1)
    has_weight = total > 0
    norm = np.divide(mat, total[:, None], out=np.zeros_like(mat), where=has_weight[:, None])

    top = norm.argmax(axis=1)
    conf = norm.max(axis=1)
    predicted = np.where(has_weight, atk_names[top], UNKNOWN).astype(object)
    if min_confidence is not None:
        predicted = np.where(has_weight & (conf < min_confidence), UNKNOWN, predicted).astype(object)

    out = summed.index.to_frame(index=False)
    out["predicted_family"] = predicted
    out["family_confidence"] = np.where(has_weight, conf, 0.0)
    if with_probs:
        out["family_probs"] = [
            {str(n): float(v) for n, v in zip(atk_names, row, strict=True) if v > 0} if ok else {}
            for row, ok in zip(norm, has_weight, strict=True)
        ]
    return out


def attach_predictions(windows: pd.DataFrame, predictions: pd.DataFrame, *, key: str = "src_ip") -> pd.DataFrame:
    """Merge `predict_families` output into a `build_windows` table. Fails if a window has no prediction."""
    need = [key, "window_start"]
    for name, df in (("windows", windows), ("predictions", predictions)):
        missing = [c for c in need if c not in df.columns]
        if missing:
            raise ValueError(f"{name} table is missing {missing}")
    cols = need + [c for c in ("predicted_family", "family_confidence", "family_probs") if c in predictions.columns]
    merged = windows.merge(predictions[cols], on=need, how="left", validate="one_to_one")
    if merged["predicted_family"].isna().any():
        raise ValueError(f"{int(merged['predicted_family'].isna().sum())} windows have no prediction; "
                         "the flows given to predict_families must be the same flows used for the windows")
    return merged