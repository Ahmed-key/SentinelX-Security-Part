"""Governance mapping and 5x5 risk scoring for detected attack families.

Likelihood is a fixed banding of a CALIBRATED attack probability (flow probability or
incident noisy-OR). It is a proxy, only as meaningful as the calibration (report ECE).
Impact is DECLARED per family. Flow count is deliberately NOT an input: noisy-OR already
saturates with flow count (see nids_core.incidents.noisy_or in the team repo). Risk = likelihood x impact.

Integration caveats (checked against the team repo nids_core.incidents.build_windows):
* build_windows fills `family` from GROUND-TRUTH attack rows and leaves it empty for windows
  with no labelled attack. That is right for evaluation. When serving, pass the PREDICTED
  family; a wrong predicted family changes the impact, so report family confusion with it.
* `noisy_or` is the probability that the window holds an attack, NOT the probability of the
  named family. Likelihood therefore means "how sure are we something malicious happened".

Three entry points:
* ``assess``: one card with all references (single flow or incident, for the UI).
* ``score_incidents``: vectorised scoring of a whole incident table (hundreds of thousands of rows per second).
* ``assess_with_family_uncertainty``: risk RANGE when the family itself is uncertain.
"""
from __future__ import annotations

import copy
import json
from functools import lru_cache
from pathlib import Path

import numpy as np
import pandas as pd

BENIGN = "BENIGN"
FALLBACK = "OtherAttack"
MAPPING_PATH = Path(__file__).resolve().parent / "grc_mapping.json"
LIKELIHOOD_BANDS = ((0.90, 5), (0.70, 4), (0.50, 3), (0.20, 2))  # below the last: 1
LEVELS = ((20, "Critical"), (12, "High"), (5, "Medium"))  # below the last: Low
REQUIRED_KEYS = (
    "mitre", "tactic", "nist_csf", "iso27001", "impact", "cia",
    "rationale", "flow_evidence_limit", "recommended_actions",
)
SCORED_COLUMNS = ["mapping_key", "mapped", "likelihood", "impact", "risk_score", "risk_level"]


def _validate(mapping: dict) -> None:
    for needed in (FALLBACK, "Unknown_Anomaly"):
        if needed not in mapping:
            raise ValueError(f"mapping must contain '{needed}'")
    for name, entry in mapping.items():
        missing = [k for k in REQUIRED_KEYS if k not in entry]
        if missing:
            raise ValueError(f"mapping entry '{name}' is missing {missing}")
        impact = entry["impact"]
        if not isinstance(impact, int) or isinstance(impact, bool) or not 1 <= impact <= 5:
            raise ValueError(f"mapping entry '{name}': impact must be an int in 1..5")


@lru_cache(maxsize=4)
def _load(path: str) -> dict:
    with open(path, encoding="utf-8") as stream:
        raw = json.load(stream)
    mapping = {k: v for k, v in raw.items() if not k.startswith("_")}
    _validate(mapping)
    return mapping


def load_mapping(path: str | Path | None = None) -> dict:
    return _load(str(path or MAPPING_PATH))


def load_meta(path: str | Path | None = None) -> dict:
    """The `_meta` block of the mapping file (evidence tags, curation status)."""
    with open(path or MAPPING_PATH, encoding="utf-8") as stream:
        return json.load(stream).get("_meta", {})


REVIEW_SCOPE = ("nist_csf", "iso27001", "control_names", "impact", "rationale")


def review_status(meta: dict | None = None) -> dict:
    """Human-review state of the mapping, read from `_meta.curation.human_review`.

    pending : a text such as "PENDING ..." (nobody has recorded a review)
    partial : a recorded review (reviewer, date, source, scope) that does not cover every item in REVIEW_SCOPE
    complete: a recorded review that covers every item in REVIEW_SCOPE
    The state is only as true as the record: this code cannot check that the review really happened.
    """
    meta = load_meta() if meta is None else meta
    raw = meta.get("curation", {}).get("human_review", "PENDING")
    if not isinstance(raw, dict):
        return {"state": "pending", "reviewer": "", "date": "", "source": "", "scope": [],
                "missing": list(REVIEW_SCOPE), "text": str(raw)}
    scope = [x for x in raw.get("scope", []) if x in REVIEW_SCOPE]
    missing = [x for x in REVIEW_SCOPE if x not in scope]
    recorded = all(str(raw.get(k, "")).strip() for k in ("reviewer", "date", "source")) and bool(scope)
    state = "pending" if not recorded else ("complete" if not missing else "partial")
    return {"state": state, "reviewer": str(raw.get("reviewer", "")), "date": str(raw.get("date", "")),
            "source": str(raw.get("source", "")), "scope": scope, "missing": missing,
            "text": "PENDING (incomplete review record)" if state == "pending" else ""}


def _check_probability(value: object) -> float:
    p = float(value)
    if not 0.0 <= p <= 1.0:  # also rejects NaN
        raise ValueError(f"probability must be within [0, 1], got {value!r}")
    return p


def likelihood_from_probability(probability: float) -> int:
    p = _check_probability(probability)
    for lower, level in LIKELIHOOD_BANDS:
        if p >= lower:
            return level
    return 1


def risk_level(score: float) -> str:
    for lower, name in LEVELS:
        if score >= lower:
            return name
    return "Low"


def assess(family: str, probability: float, mapping: dict | None = None) -> dict | None:
    """Risk card for one flow or incident. Returns None for BENIGN (no risk entry).

    A family without an entry falls back to OtherAttack and is marked mapped=False.
    """
    mapping = mapping if mapping is not None else load_mapping()
    name = str(family).strip()
    if name.upper() == BENIGN:
        return None
    p = _check_probability(probability)
    mapped = name in mapping
    key = name if mapped else FALLBACK
    entry = copy.deepcopy(mapping[key])
    likelihood = likelihood_from_probability(p)
    score = likelihood * entry["impact"]
    return {
        "family": name,
        "mapping_key": key,
        "mapped": mapped,
        "probability": p,
        "mitre": entry["mitre"],
        "tactic": entry["tactic"],
        "nist_csf": entry["nist_csf"],
        "iso27001": entry["iso27001"],
        "cia": entry["cia"],
        "likelihood": likelihood,
        "impact": entry["impact"],
        "risk_score": score,
        "risk_level": risk_level(score),
        "rationale": entry["rationale"],
        "flow_evidence_limit": entry["flow_evidence_limit"],
        "recommended_actions": entry["recommended_actions"],
    }


def score_incidents(
    incidents: pd.DataFrame,
    family_col: str = "family",
    prob_col: str = "noisy_or",
    mapping: dict | None = None,
) -> pd.DataFrame:
    """Vectorised scoring. Returns a copy of the scorable rows with SCORED_COLUMNS added.

    Rows with a missing or empty family, a missing probability, or the BENIGN family are dropped.
    A probability outside [0, 1] or a non-numeric value raises ValueError. Families without a mapping
    entry fall back to OtherAttack and get mapped=False. Result is identical to calling `assess` per row.
    """
    mapping = mapping if mapping is not None else load_mapping()
    family = incidents[family_col].astype("string").str.strip()
    try:
        prob = pd.to_numeric(incidents[prob_col], errors="raise")
    except (ValueError, TypeError) as exc:
        raise ValueError(f"column '{prob_col}' must be numeric: {exc}") from exc
    keep = (family.notna() & prob.notna() & (family != "") & (family.str.upper() != BENIGN)).to_numpy()
    out = incidents.loc[keep].copy()
    fam = family[keep].astype(object)
    p = prob[keep].to_numpy(dtype="float64")
    if p.size and ((p < 0.0) | (p > 1.0)).any():
        raise ValueError(f"column '{prob_col}' has probabilities outside [0, 1]")

    mapped = fam.isin(list(mapping)).to_numpy()
    key = fam.where(mapped, FALLBACK)
    impact_of = {name: entry["impact"] for name, entry in mapping.items()}
    impact = key.map(impact_of).to_numpy(dtype="int64")
    likelihood = np.select([p >= lower for lower, _ in LIKELIHOOD_BANDS],
                           [level for _, level in LIKELIHOOD_BANDS], default=1).astype("int64")
    score = likelihood * impact
    level = np.select([score >= lower for lower, _ in LEVELS], [name for _, name in LEVELS], default="Low")

    out["mapping_key"] = key.to_numpy()
    out["mapped"] = mapped
    out["likelihood"] = likelihood
    out["impact"] = impact
    out["risk_score"] = score
    out["risk_level"] = level
    return out


def risk_register(
    incidents: pd.DataFrame,
    family_col: str = "family",
    prob_col: str = "noisy_or",
    mapping: dict | None = None,
) -> pd.DataFrame:
    """One row per family from an incidents table (rows without a family are skipped)."""
    mapping = mapping if mapping is not None else load_mapping()
    columns = [
        "family", "n_incidents", "mean_probability", "max_probability",
        "max_risk_score", "mean_risk_score", "risk_level", "tactic",
        "mitre_ids", "nist_csf", "iso27001", "mapped",
    ]
    scored = score_incidents(incidents, family_col, prob_col, mapping)
    if scored.empty:
        return pd.DataFrame(columns=columns)
    scored = scored.assign(_family=scored[family_col].astype(str).str.strip(),
                           _p=pd.to_numeric(scored[prob_col]))
    out = scored.groupby("_family", sort=False).agg(
        n_incidents=("risk_score", "size"),
        mean_probability=("_p", "mean"),
        max_probability=("_p", "max"),
        max_risk_score=("risk_score", "max"),
        mean_risk_score=("risk_score", "mean"),
        mapping_key=("mapping_key", "first"),
        mapped=("mapped", "first"),
    )
    out["risk_level"] = out["max_risk_score"].map(lambda s: risk_level(int(s)))
    out["tactic"] = out["mapping_key"].map(lambda k: mapping[k]["tactic"])
    out["mitre_ids"] = out["mapping_key"].map(lambda k: ", ".join(x["id"] for x in mapping[k]["mitre"]))
    out["nist_csf"] = out["mapping_key"].map(lambda k: ", ".join(mapping[k]["nist_csf"]))
    out["iso27001"] = out["mapping_key"].map(lambda k: ", ".join(mapping[k]["iso27001"]))
    out["mapped"] = out["mapped"].astype(bool)
    out = out.sort_values(["max_risk_score", "n_incidents"], ascending=False)
    out.index.name = "family"
    return out.reset_index()[columns]


def assess_with_family_uncertainty(
    family_probs: dict[str, float],
    attack_probability: float,
    mapping: dict | None = None,
    min_weight: float = 0.05,
) -> dict:
    """Risk RANGE for an incident whose family is uncertain.

    `family_probs` are the model's probabilities over attack families (BENIGN mass is ignored and the rest
    is renormalised). Impact is declared per family, so a confusion between a low-impact family (PortScan)
    and a high-impact one (Infiltration) moves the risk a lot; a single point estimate would hide that.
    Returns the point estimate for the most probable family, the probability-weighted expected risk, and the
    low/high risk over every family whose weight is at least `min_weight`.
    """
    mapping = mapping if mapping is not None else load_mapping()
    p = _check_probability(attack_probability)
    items: list[tuple[str, float]] = []
    for name, weight in family_probs.items():
        w = float(weight)
        if not np.isfinite(w) or w < 0.0:
            raise ValueError(f"family probability for {name!r} must be a finite number >= 0")
        if str(name).strip().upper() != BENIGN:
            items.append((str(name).strip(), w))
    total = sum(w for _, w in items)
    if total <= 0.0:
        raise ValueError("no attack-family probability mass")
    rows = []
    for name, w in items:
        key = name if name in mapping else FALLBACK
        rows.append((name, w / total, mapping[key]["impact"]))
    likelihood = likelihood_from_probability(p)
    top_name, top_weight, top_impact = max(rows, key=lambda r: r[1])
    plausible = [r for r in rows if r[1] >= min_weight] or rows
    low_impact = min(r[2] for r in plausible)
    high_name, _, high_impact = max(plausible, key=lambda r: (r[2], r[1]))
    expected_impact = sum(w * impact for _, w, impact in rows)
    return {
        "likelihood": likelihood,
        "top_family": top_name,
        "top_family_weight": top_weight,
        "point_risk": likelihood * top_impact,
        "point_level": risk_level(likelihood * top_impact),
        "expected_impact": expected_impact,
        "expected_risk": likelihood * expected_impact,
        "risk_low": likelihood * low_impact,
        "risk_high": likelihood * high_impact,
        "level_low": risk_level(likelihood * low_impact),
        "level_high": risk_level(likelihood * high_impact),
        "worst_case_family": high_name,
        "range_crosses_levels": risk_level(likelihood * low_impact) != risk_level(likelihood * high_impact),
    }