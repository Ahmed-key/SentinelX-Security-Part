"""Bridge between the AI side's incident table and the GRC layer.

The team's `nids_core.incidents.build_windows` fills `family` from GROUND TRUTH. That is right for
evaluation and WRONG for serving: scoring risk from ground truth would leak the answer. This adapter
refuses to treat `family` as a prediction unless the caller says it is evaluating. It does not import the
team's code; it only checks the table it is given against the contract.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from . import risk

CONTRACT = ("noisy_or", "src_ip", "window_start")   # n_flows is optional but used when present


def contract_problems(df: pd.DataFrame, family_col: str = "family") -> list[str]:
    """Human-readable list of ways `df` breaks the incident-table contract (empty list = fine)."""
    problems = [f"missing column '{c}'" for c in (family_col, *CONTRACT) if c not in df.columns]
    if "noisy_or" in df.columns:
        p = pd.to_numeric(df["noisy_or"], errors="coerce")
        if (p.isna() & df["noisy_or"].notna()).any():
            problems.append("'noisy_or' has non-numeric values")
        if ((p < 0) | (p > 1)).any():
            problems.append("'noisy_or' has values outside [0, 1]")
        if np.isinf(p.to_numpy(dtype="float64", na_value=np.nan)).any():
            problems.append("'noisy_or' has infinite values")
    return problems


def prepare(windows: pd.DataFrame, *, predicted_family_col: str | None = None,
            evaluation: bool = False) -> pd.DataFrame:
    """Return a table with a `family` column that is safe to score.

    serving (default): `predicted_family_col` is required and is used as `family`. Passing only the
    ground-truth `family` column raises, so a serving path can not silently score from labels.
    evaluation=True: the ground-truth `family` column is used as it is, and the result is marked
    (`attrs["family_source"] == "ground_truth"`) so a report can say so.
    """
    if evaluation and predicted_family_col is None:
        source, out = "ground_truth", windows.copy()
        if "family" not in out.columns:
            raise ValueError("evaluation mode needs the ground-truth 'family' column")
    elif predicted_family_col is not None:
        if predicted_family_col not in windows.columns:
            raise ValueError(f"predicted family column '{predicted_family_col}' not found")
        out = windows.copy()
        out["family"] = out[predicted_family_col]
        source = "predicted"
    else:
        raise ValueError("serving mode needs predicted_family_col; the 'family' column built by build_windows is "
                         "ground truth. Pass evaluation=True only when you are evaluating on labelled data.")
    problems = contract_problems(out)
    if problems:
        raise ValueError("incident table breaks the contract: " + "; ".join(problems))
    out.attrs["family_source"] = source
    return out


def attach_risk_range(scored: pd.DataFrame, family_probs_col: str, top_n: int = 200) -> pd.DataFrame:
    """Add risk_low / risk_high / worst_case_family for the `top_n` highest-risk rows.

    `family_probs_col` holds a dict {family: probability} per row (the model's family distribution). The range
    needs a Python call per row, so it is limited to the rows an analyst will actually read.
    """
    if family_probs_col not in scored.columns:
        raise ValueError(f"column '{family_probs_col}' not found")
    out = scored.copy()
    for col in ("risk_low", "risk_high"):
        out[col] = np.nan
    out["worst_case_family"] = pd.Series([None] * len(out), index=out.index, dtype="object")
    mapping = risk.load_mapping()
    order = out.sort_values(["risk_score", "noisy_or"], ascending=False).head(top_n).index
    for idx in order:
        probs = out.at[idx, family_probs_col]
        if not isinstance(probs, dict) or not probs:
            continue
        try:
            r = risk.assess_with_family_uncertainty(probs, float(out.at[idx, "noisy_or"]), mapping)
        except ValueError:
            continue
        out.at[idx, "risk_low"] = r["risk_low"]
        out.at[idx, "risk_high"] = r["risk_high"]
        out.at[idx, "worst_case_family"] = r["worst_case_family"]
    return out