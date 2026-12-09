import json
import re
from pathlib import Path

import pandas as pd
import pytest
import yaml

from sentinelx_grc import risk

REPO = Path(__file__).resolve().parents[1]
PROFILES = sorted((REPO / "configs" / "profiles").glob("*.yaml"))
# Every non-benign family of EVERY dataset profile must have its own mapping entry,
# so a new profile or family fails here instead of silently falling back to OtherAttack.
FAMILIES = sorted({
    family
    for path in PROFILES
    for cfg in [yaml.safe_load(path.read_text(encoding="utf-8"))]
    for family in cfg["labels"]["families"]
    if family != cfg["labels"]["benign_label"]
})
MAPPING = risk.load_mapping()

MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
NIST_RE = re.compile(r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}$")
ISO_RE = re.compile(r"^A\.[5-8]\.\d{1,2}$")


def test_profiles_were_found():
    assert len(PROFILES) >= 2 and "PortScan" in FAMILIES and "Exploits" in FAMILIES


@pytest.mark.parametrize("family", FAMILIES)
def test_every_dataset_family_has_an_entry(family):
    assert family in MAPPING


def test_meta_states_review_status():
    raw = json.loads(risk.MAPPING_PATH.read_text(encoding="utf-8"))
    assert risk.review_status(raw["_meta"])["state"] in ("pending", "partial", "complete")


@pytest.mark.parametrize("name", sorted(MAPPING))
def test_entry_is_complete_and_well_formed(name):
    entry = MAPPING[name]
    for key in risk.REQUIRED_KEYS:
        assert key in entry
    assert 1 <= entry["impact"] <= 5
    assert entry["tactic"].strip() and entry["rationale"].strip()
    assert entry["flow_evidence_limit"].strip()
    assert len(entry["recommended_actions"]) >= 3
    for item in entry["mitre"]:
        assert MITRE_RE.match(item["id"]) and item["name"].strip()
    assert all(NIST_RE.match(c) for c in entry["nist_csf"]) and entry["nist_csf"]
    assert all(ISO_RE.match(c) for c in entry["iso27001"]) and entry["iso27001"]
    assert set(entry["cia"]) <= {"C", "I", "A"}


@pytest.mark.parametrize("p, expected", [
    (1.0, 5), (0.90, 5), (0.8999, 4), (0.70, 4), (0.6999, 3),
    (0.50, 3), (0.4999, 2), (0.20, 2), (0.1999, 1), (0.0, 1),
])
def test_likelihood_band_boundaries(p, expected):
    assert risk.likelihood_from_probability(p) == expected


@pytest.mark.parametrize("score, level", [
    (1, "Low"), (4, "Low"), (5, "Medium"), (11, "Medium"),
    (12, "High"), (19, "High"), (20, "Critical"), (25, "Critical"),
])
def test_risk_level_boundaries(score, level):
    assert risk.risk_level(score) == level


@pytest.mark.parametrize("bad", [float("nan"), -0.01, 1.01])
def test_invalid_probability_is_rejected(bad):
    with pytest.raises(ValueError):
        risk.assess("PortScan", bad)
    with pytest.raises(ValueError):
        risk.likelihood_from_probability(bad)


def test_score_range_and_level_over_full_grid():
    for name in MAPPING:
        for i in range(21):
            card = risk.assess(name, i / 20)
            assert 1 <= card["risk_score"] <= 25
            assert card["risk_score"] == card["likelihood"] * card["impact"]
            assert card["risk_level"] == risk.risk_level(card["risk_score"])


def test_benign_has_no_risk_entry_case_insensitive():
    assert risk.assess("BENIGN", 0.9) is None
    assert risk.assess("benign", 0.9) is None


def test_unmapped_family_falls_back_and_is_marked():
    card = risk.assess("UNMAPPED", 0.8)
    assert card["mapped"] is False and card["mapping_key"] == risk.FALLBACK
    assert card["risk_score"] == 4 * MAPPING[risk.FALLBACK]["impact"]


def test_returned_card_does_not_mutate_the_shared_mapping():
    card = risk.assess("PortScan", 0.9)
    card["mitre"].append({"id": "T0000", "name": "x"})
    card["recommended_actions"].clear()
    again = risk.assess("PortScan", 0.9)
    assert len(again["mitre"]) == len(MAPPING["PortScan"]["mitre"])
    assert again["recommended_actions"]


def test_bad_mapping_file_is_rejected(tmp_path):
    bad = {k: dict(v) for k, v in MAPPING.items()}
    bad["DoS"]["impact"] = 9
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(ValueError):
        risk.load_mapping(path)


def test_risk_register_aggregates_and_sorts():
    inc = pd.DataFrame({
        "family": ["PortScan", "PortScan", "DoS", None, "BENIGN", "MadeUp"],
        "noisy_or": [0.95, 0.4, 0.8, 0.9, 0.9, 0.6],
    })
    reg = risk.risk_register(inc)
    assert list(reg["family"]) == ["DoS", "PortScan", "MadeUp"]
    ps = reg[reg["family"] == "PortScan"].iloc[0]
    assert ps["n_incidents"] == 2 and ps["max_risk_score"] == 5 * 2
    assert bool(reg[reg["family"] == "MadeUp"].iloc[0]["mapped"]) is False


def test_risk_register_empty_input_keeps_columns():
    reg = risk.risk_register(pd.DataFrame({"family": [None], "noisy_or": [0.5]}))
    assert reg.empty and "max_risk_score" in reg.columns


def test_controls_catalog_names_every_code_used_in_the_mapping():
    catalog = json.loads((risk.MAPPING_PATH.parent / "controls_catalog.json").read_text(encoding="utf-8"))
    for name, entry in MAPPING.items():
        for code in entry["nist_csf"]:
            assert catalog["nist_csf"].get(code, "").strip(), f"{name}: NIST code {code} has no name"
        for code in entry["iso27001"]:
            assert catalog["iso27001"].get(code, "").strip(), f"{name}: ISO code {code} has no name"


def test_score_incidents_matches_assess_row_by_row():
    import numpy as np
    rng = np.random.default_rng(0)
    names = list(MAPPING) + ["UNKNOWN_X", "benign", None, " PortScan "]
    df = pd.DataFrame({"family": rng.choice(np.array(names, dtype=object), 2000),
                       "noisy_or": np.round(rng.uniform(0, 1, 2000), 3)})
    scored = risk.score_incidents(df)
    for _, row in scored.iterrows():
        card = risk.assess(row["family"], row["noisy_or"])
        assert (card["likelihood"], card["impact"], card["risk_score"], card["risk_level"]) == (
            row["likelihood"], row["impact"], row["risk_score"], row["risk_level"])
        assert card["mapping_key"] == row["mapping_key"] and card["mapped"] == row["mapped"]
    assert len(scored) == int(df["family"].notna().sum() - df["family"].astype("string").str.strip()
                              .str.upper().eq("BENIGN").sum())


def test_score_incidents_boundaries_and_empty():
    df = pd.DataFrame({"family": ["DoS"] * 6, "noisy_or": [0.0, 0.1999, 0.20, 0.50, 0.90, 1.0]})
    assert list(risk.score_incidents(df)["likelihood"]) == [1, 1, 2, 3, 5, 5]
    empty = risk.score_incidents(pd.DataFrame({"family": [None, "BENIGN"], "noisy_or": [0.5, 0.9]}))
    assert empty.empty and set(risk.SCORED_COLUMNS) <= set(empty.columns)


@pytest.mark.parametrize("bad", [[1.5], [-0.1], [float("inf")]])
def test_score_incidents_rejects_out_of_range(bad):
    with pytest.raises(ValueError):
        risk.score_incidents(pd.DataFrame({"family": ["DoS"], "noisy_or": bad}))


def test_score_incidents_rejects_non_numeric_probability():
    with pytest.raises(ValueError):
        risk.score_incidents(pd.DataFrame({"family": ["DoS"], "noisy_or": ["high"]}))


def test_score_incidents_does_not_modify_input():
    df = pd.DataFrame({"family": ["DoS", None], "noisy_or": [0.9, 0.1]})
    before = df.copy(deep=True)
    risk.score_incidents(df)
    pd.testing.assert_frame_equal(df, before)


def test_uncertainty_range_spans_families():
    out = risk.assess_with_family_uncertainty({"PortScan": 0.55, "Infiltration": 0.40, "BENIGN": 0.05}, 0.95)
    assert out["likelihood"] == 5 and out["top_family"] == "PortScan"
    assert out["risk_low"] == 5 * MAPPING["PortScan"]["impact"]
    assert out["risk_high"] == 5 * MAPPING["Infiltration"]["impact"]
    assert out["worst_case_family"] == "Infiltration" and out["range_crosses_levels"] is True
    assert out["risk_low"] <= out["expected_risk"] <= out["risk_high"]


def test_uncertainty_ignores_tiny_weights_and_handles_certainty():
    out = risk.assess_with_family_uncertainty({"DoS": 0.97, "Heartbleed": 0.03}, 0.8)
    assert out["worst_case_family"] == "DoS" and out["risk_low"] == out["risk_high"]
    one = risk.assess_with_family_uncertainty({"Worms": 1.0}, 0.5)
    assert one["risk_low"] == one["risk_high"] == one["point_risk"]


@pytest.mark.parametrize("probs", [{}, {"BENIGN": 1.0}, {"DoS": -0.1}, {"DoS": float("nan")}])
def test_uncertainty_rejects_bad_input(probs):
    with pytest.raises(ValueError):
        risk.assess_with_family_uncertainty(probs, 0.9)


def test_uncertainty_unknown_family_uses_fallback_impact():
    out = risk.assess_with_family_uncertainty({"NovelThing": 1.0}, 1.0)
    assert out["risk_high"] == 5 * MAPPING[risk.FALLBACK]["impact"]