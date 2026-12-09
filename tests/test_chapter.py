import json
from pathlib import Path

from sentinelx_grc import bench, chapter, risk

ROOT = Path(__file__).resolve().parents[1]


def test_bench_structure_and_label():
    data = bench.run(sizes=(2_000, 5_000), repeats=2)
    assert [r["rows"] for r in data["results"]] == [2_000, 5_000]
    assert all(r["median_seconds"] >= 0 and len(r["runs_seconds"]) == 2 for r in data["results"])
    assert "SYNTHETIC" in data["label"] and "timing" in data["label"]
    json.dumps(data)


def test_bench_data_scores_without_error():
    frame = bench.synthetic_incidents(1_000)
    out = risk.score_incidents(frame)
    assert len(out) == 1_000 and out["risk_score"].between(1, 25).all()


def test_chapter_reads_the_repository_and_never_invents(tmp_path):
    text = chapter.build_chapter(ROOT, tests=None)
    families = [k for k in risk.load_mapping() if not k.startswith("_")]
    assert f"Entries: {len(families)}" in text
    assert "count not measured" in text                    # no number is invented when tests were not counted
    assert "TODO" not in text and "xxx" not in text.lower()
    for tid in ("T1", "T5", "T13"):
        assert f"| {tid} |" in text


def test_chapter_states_the_review_state_truthfully():
    text = chapter.build_chapter(ROOT)
    rev = risk.review_status()
    if rev["state"] == "pending":
        assert "Human review: none recorded" in text
    else:
        assert rev["reviewer"] in text and rev["date"] in text
    if risk.load_meta()["curation"].get("source_check"):
        assert "not a human review" in text                # the assistant comparison is never presented as human
    else:
        assert "Comparison with published sources: not recorded" in text


def test_chapter_uses_measured_files_when_present(tmp_path):
    (tmp_path / "docs" / "grc").mkdir(parents=True)
    for name in ("threat_model.md", "grc_methodology.md"):
        (tmp_path / "docs" / name).write_text((ROOT / "docs" / name).read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "docs" / "grc" / "benchmark.json").write_text(json.dumps(bench.run((1_000,), 1)), encoding="utf-8")
    (tmp_path / "docs" / "grc" / "pip_audit.txt").write_text("RAN on 2026-12-06\nNo known vulnerabilities found\n",
                                                            encoding="utf-8")
    text = chapter.build_chapter(tmp_path, tests=123)
    assert "123 collected" in text and "1,000 rows" in text and "No known vulnerabilities found" in text