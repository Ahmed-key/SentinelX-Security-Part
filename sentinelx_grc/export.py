"""Export the scored incidents as a risk register (CSV or JSON) that is safe to open and to share.

Every text cell is neutralised against spreadsheet formula injection, IPs are masked by default, and the
file starts with the evidence and review status so a register can not be passed around without them.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
from typing import BinaryIO

import pandas as pd

from . import risk
from .sanitize import mask_ip, safe_text, sanitize_dataframe

ALLOWED_SUFFIXES = {".csv", ".json"}
COLUMNS = ["window_start", "src_ip", "family", "noisy_or", "likelihood", "impact", "risk_score", "risk_level",
           "tactic", "mitre_ids", "nist_csf", "iso27001", "first_action", "mapped"]


def build_register(incidents: pd.DataFrame, *, family_col: str = "family", prob_col: str = "noisy_or",
                   host_col: str = "src_ip", time_col: str = "window_start", min_probability: float = 0.5,
                   mask_ips: bool = True, mapping: dict | None = None) -> pd.DataFrame:
    """Scored incidents above the probability threshold, sorted by risk, with the references attached."""
    mapping = mapping or risk.load_mapping()
    scored = risk.score_incidents(incidents, family_col, prob_col, mapping)
    scored = scored[pd.to_numeric(scored[prob_col]) >= min_probability]
    key = scored["mapping_key"]
    out = pd.DataFrame({
        "window_start": scored[time_col].astype(str) if time_col in scored.columns else "",
        "src_ip": (scored[host_col].map(mask_ip) if mask_ips else scored[host_col].map(lambda v: safe_text(v, 45, False)))
        if host_col in scored.columns else "",
        "family": scored[family_col].map(lambda v: safe_text(v, 60, escape=False)),
        "noisy_or": pd.to_numeric(scored[prob_col]).round(4),
        "likelihood": scored["likelihood"], "impact": scored["impact"],
        "risk_score": scored["risk_score"], "risk_level": scored["risk_level"],
        "tactic": key.map(lambda k: mapping[k]["tactic"]),
        "mitre_ids": key.map(lambda k: ", ".join(m["id"] for m in mapping[k]["mitre"])),
        "nist_csf": key.map(lambda k: ", ".join(mapping[k]["nist_csf"])),
        "iso27001": key.map(lambda k: ", ".join(mapping[k]["iso27001"])),
        "first_action": key.map(lambda k: mapping[k]["recommended_actions"][0]),
        "mapped": scored["mapped"],
    })
    return out.sort_values(["risk_score", "noisy_or"], ascending=False, kind="stable").reset_index(drop=True)[COLUMNS]


def _header(synthetic: bool) -> dict:
    rev = risk.review_status()
    meta = risk.load_meta()
    return {"mapping_version": meta.get("version", "unknown"), "review_state": rev["state"],
            "evidence": meta.get("evidence", {}), "synthetic": bool(synthetic),
            "note": "Likelihood is a banding of a probability; impact is declared per family."}


def export_register(register: pd.DataFrame, target: str | Path | BinaryIO, *, fmt: str | None = None,
                    synthetic: bool = False) -> int:
    """Write the register. Returns the number of rows. `fmt` is inferred from a path suffix."""
    if isinstance(target, (str, Path)):
        path = Path(target)
        fmt = fmt or path.suffix.lower().lstrip(".")
        if path.suffix.lower() not in ALLOWED_SUFFIXES:
            raise ValueError(f"output must end in one of {sorted(ALLOWED_SUFFIXES)}")
        if not path.parent.exists():
            raise ValueError(f"output folder does not exist: {path.parent}")
    if fmt not in ("csv", "json"):
        raise ValueError("fmt must be 'csv' or 'json'")
    clean = sanitize_dataframe(register)   # handles object AND pandas string dtypes
    head = _header(synthetic)
    if fmt == "json":
        payload = json.dumps({"_meta": head, "incidents": json.loads(clean.to_json(orient="records"))},
                             indent=2, ensure_ascii=False) + "\n"
        data = payload.encode("utf-8")
    else:
        comment = "# " + json.dumps(head, ensure_ascii=False).replace("\n", " ") + "\n"
        buf = io.StringIO()
        clean.to_csv(buf, index=False, lineterminator="\n")
        data = (comment + buf.getvalue()).encode("utf-8")
    if isinstance(target, (str, Path)):
        Path(target).write_bytes(data)
    else:
        target.write(data)
    return len(clean)