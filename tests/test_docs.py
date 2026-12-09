"""Keep docs/grc_methodology.md in step with the code, so the documented numbers cannot drift."""
from pathlib import Path

from sentinelx_grc import risk

REPO = Path(__file__).resolve().parents[1]
TEXT = (REPO / "docs" / "grc_methodology.md").read_text(encoding="utf-8")
MAPPING = risk.load_mapping()


def test_likelihood_bands_documented():
    for lower, level in risk.LIKELIHOOD_BANDS:
        assert f"| p >= {lower:.2f} | {level} |" in TEXT
    assert "| p < 0.20 | 1 |" in TEXT


def test_every_family_row_matches_mapping():
    for family, entry in MAPPING.items():
        rows = [line for line in TEXT.splitlines() if line.startswith(f"| {family} |")]
        assert len(rows) == 1, family
        assert rows[0].split("|")[2].strip() == str(entry["impact"]), family


def test_risk_levels_documented():
    for text in ("Low 1-4", "Medium 5-11", "High 12-19", "Critical 20-25"):
        assert text in TEXT


def test_threat_model_has_the_planned_gates():
    threat = (REPO / "docs" / "threat_model.md").read_text(encoding="utf-8")
    for needle in ("formula injection", "oversized", "deserialization", "pip-audit"):
        assert needle in threat