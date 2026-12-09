from pathlib import Path

from sentinelx_grc import coverage, risk

DOC = Path(__file__).resolve().parents[1] / "docs" / "coverage_matrix.md"


def test_every_family_is_in_the_matrix():
    df = coverage.coverage_matrix()
    assert set(df["family"]) == set(risk.load_mapping())


def test_all_codes_have_names_in_the_catalog():
    idx = coverage.control_index()
    assert idx["missing_name"] == {"nist_csf": [], "iso27001": []}


def test_document_is_in_step_with_the_code():
    assert DOC.exists(), "run: python -m sentinelx_grc.coverage --out docs/coverage_matrix.md"
    assert DOC.read_text(encoding="utf-8") == coverage.render_markdown()