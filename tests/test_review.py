"""Human-review record: honest by construction (needs confirmation, a source, and shows in the report)."""
import json
import shutil

import pytest

from sentinelx_grc import review, risk

FULL = list(risk.REVIEW_SCOPE)


@pytest.fixture()
def files(tmp_path):
    m = tmp_path / "grc_mapping.json"
    c = tmp_path / "controls_catalog.json"
    shutil.copy(risk.MAPPING_PATH, m)
    shutil.copy(review.CATALOG_PATH, c)
    # start every test from an UNREVIEWED mapping, whatever state the real repo file is in
    raw = json.loads(m.read_text(encoding="utf-8"))
    curation = raw["_meta"]["curation"]
    curation["human_review"] = "PENDING (test fixture)"
    curation.pop("review_history", None)
    curation.pop("source_check", None)
    raw["_meta"]["evidence"]["nist_csf"] = "RECALL: test fixture"
    raw["_meta"]["evidence"]["iso27001"] = "RECALL: test fixture"
    m.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    cat = json.loads(c.read_text(encoding="utf-8"))
    cat["_meta"] = {"evidence": "RECALL: test fixture", "human_review": "PENDING"}
    c.write_text(json.dumps(cat, indent=2), encoding="utf-8")
    return m, c


def _meta(path):
    return json.loads(path.read_text(encoding="utf-8"))["_meta"]


def test_shipped_mapping_has_a_consistent_review_record():
    """Whatever the state, a recorded review must name a person, a date and a source."""
    st = risk.review_status()
    assert st["state"] in ("pending", "partial", "complete")
    if st["state"] != "pending":
        assert st["reviewer"] and st["date"] and st["source"] and st["scope"]


def test_refuses_without_confirmation(files):
    with pytest.raises(ValueError, match="confirmation"):
        review.record_review("A Person", "NIST CSF 2.0 PDF", ["impact"], mapping_path=files[0])


@pytest.mark.parametrize("kwargs", [
    {"reviewer": "", "source": "NIST CSF 2.0 PDF", "scope": ["impact"]},
    {"reviewer": "A Person", "source": "", "scope": ["impact"]},
    {"reviewer": "A Person", "source": "NIST CSF 2.0 PDF", "scope": []},
    {"reviewer": "A Person", "source": "NIST CSF 2.0 PDF", "scope": ["everything"]},
])
def test_refuses_empty_name_source_or_bad_scope(files, kwargs):
    with pytest.raises(ValueError):
        review.record_review(mapping_path=files[0], catalog_path=files[1], confirmed=True, **kwargs)


def test_partial_then_complete_keeps_history_and_changes_evidence(files):
    m, c = files
    review.record_review("A Person", "NIST CSF 2.0 PDF section 3", ["nist_csf"], date="2026-12-07",
                         mapping_path=m, catalog_path=c, confirmed=True)
    st = risk.review_status(_meta(m))
    assert st["state"] == "partial" and st["scope"] == ["nist_csf"] and "iso27001" in st["missing"]
    assert _meta(m)["evidence"]["nist_csf"].startswith("SRC: checked by A Person")
    assert "A Person" not in _meta(m)["evidence"]["iso27001"]           # not claimed by the human
    review.record_review("A Person", "ISO 27001:2022 Annex A, university copy", ["iso27001", "control_names",
                         "impact", "rationale"], date="2026-12-08", mapping_path=m, catalog_path=c, confirmed=True)
    meta = _meta(m)
    assert risk.review_status(meta)["state"] == "complete"
    assert len(meta["curation"]["review_history"]) == 1
    assert not meta["version"].endswith("-draft")
    assert "A Person" in _meta(c)["human_review"]


def test_bad_date_is_rejected(files):
    with pytest.raises(ValueError):
        review.record_review("A Person", "NIST CSF 2.0 PDF", ["impact"], date="07/12/2026",
                             mapping_path=files[0], catalog_path=files[1], confirmed=True)


def test_incomplete_record_counts_as_pending():
    meta = {"curation": {"human_review": {"reviewer": "", "date": "2026-12-07", "source": "x", "scope": ["impact"]}}}
    assert risk.review_status(meta)["state"] == "pending"


def test_checklist_lists_every_family_and_control():
    text = review.checklist_markdown()
    for family in risk.load_mapping():
        assert f"### {family}" in text
    assert "[ ]" in text and "[x]" not in text.lower()


def test_cli_status_and_refusal(capsys):
    assert review.main(["--status"]) == 0
    assert '"state"' in capsys.readouterr().out
    assert review.main(["--record", "--reviewer", "A Person", "--source", "some document v1", "--scope", "impact"]) == 2


def _report_text():
    import io

    from pypdf import PdfReader

    from sentinelx_grc import demo
    from sentinelx_grc.report import build_report

    buf = io.BytesIO()
    build_report(demo.make_demo_incidents(), buf, synthetic=True)
    return " ".join(" ".join(p.extract_text().split()) for p in PdfReader(buf).pages)


def test_report_reflects_review_state(files, monkeypatch):
    m, c = files
    monkeypatch.setattr(risk, "MAPPING_PATH", m)
    monkeypatch.setattr(review, "CATALOG_PATH", c)
    assert "not reviewed by a human yet" in _report_text()
    review.record_review("Test Reviewer", "NIST CSF 2.0 PDF", ["nist_csf"], mapping_path=m, catalog_path=c,
                         confirmed=True)
    text = _report_text()
    assert "partly reviewed by Test Reviewer" in text and "DRAFT" in text
    review.record_review("Test Reviewer", "NIST CSF 2.0 PDF", ["iso27001", "control_names", "impact", "rationale"],
                         mapping_path=m, catalog_path=c, confirmed=True)
    text = _report_text()
    assert "Reviewed by Test Reviewer" in text and "not reviewed" not in text and "DRAFT" not in text


def test_source_check_is_not_a_human_review(files):
    m, c = files
    checks = [{"item": "nist_csf", "result": "8 of 8 match", "source": "NIST CSWP 29"},
              {"item": "iso27001", "result": "13 of 13 match", "source": "two public lists"},
              {"item": "control_names", "result": "21 of 21 match", "source": "NIST CSWP 29, public ISO lists"}]
    rec = review.record_source_check("An Assistant", checks, ["one observation"], date="2026-12-06",
                                     mapping_path=m, catalog_path=c)
    meta = _meta(m)
    assert rec["by"] == "An Assistant" and meta["curation"]["source_check"]["checks"] == checks
    assert risk.review_status(meta)["state"] == "pending"                      # still no human review
    assert "no human review yet" in meta["evidence"]["nist_csf"] and meta["evidence"]["nist_csf"].startswith("SRC")
    assert "no human review yet" in _meta(c)["evidence"]
    assert _meta(c)["human_review"] == "PENDING"


def test_source_check_validates_input(files):
    with pytest.raises(ValueError):
        review.record_source_check("", [{"item": "x", "result": "y", "source": "z"}], mapping_path=files[0])
    with pytest.raises(ValueError):
        review.record_source_check("An Assistant", [{"item": "nist_csf", "result": "", "source": "z"}],
                                   mapping_path=files[0])


def test_human_review_overrides_assistant_evidence(files):
    m, c = files
    review.record_source_check("An Assistant", [{"item": "nist_csf", "result": "8 of 8", "source": "NIST CSWP 29"}],
                               mapping_path=m, catalog_path=c)
    review.record_review("Test Reviewer", "NIST CSF 2.0 PDF", ["nist_csf"], mapping_path=m, catalog_path=c,
                         confirmed=True)
    assert "Test Reviewer" in _meta(m)["evidence"]["nist_csf"]
    review.record_source_check("An Assistant", [{"item": "nist_csf", "result": "again", "source": "NIST CSWP 29"}],
                               mapping_path=m, catalog_path=c)
    assert "Test Reviewer" in _meta(m)["evidence"]["nist_csf"]        # not overwritten by the assistant


def test_each_scope_item_keeps_its_own_source(files):
    m, c = files
    review.record_review("A Person", "NIST CSF 2.0 PDF", ["nist_csf"], mapping_path=m, catalog_path=c, confirmed=True)
    review.record_review("A Person", "dataset descriptions", ["impact"], mapping_path=m, catalog_path=c,
                         confirmed=True)
    rec = _meta(m)["curation"]["human_review"]
    assert rec["sources"] == {"nist_csf": "NIST CSF 2.0 PDF", "impact": "dataset descriptions"}
    assert "NIST CSF 2.0 PDF" in rec["source"] and "dataset descriptions" in rec["source"]
    assert "dataset descriptions" not in _meta(m)["evidence"]["nist_csf"]
    review.record_review("A Person", "re-read the PDF", ["nist_csf"], mapping_path=m, catalog_path=c, confirmed=True)
    assert _meta(m)["curation"]["human_review"]["sources"]["nist_csf"] == "re-read the PDF"
    assert _meta(m)["curation"]["human_review"]["sources"]["impact"] == "dataset descriptions"