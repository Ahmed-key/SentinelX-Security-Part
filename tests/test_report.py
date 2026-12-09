import datetime as dt
import io

import pandas as pd
import pytest
from pypdf import PdfReader

from sentinelx_grc import report, risk
from sentinelx_grc.demo import make_demo_incidents

FIXED = dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.timezone.utc)


def text_of(path):
    return "\n".join(page.extract_text() for page in PdfReader(str(path)).pages)


@pytest.fixture(scope="module")
def demo_pdf(tmp_path_factory):
    out = tmp_path_factory.mktemp("rep") / "demo.pdf"
    report.build_report(make_demo_incidents(), out, synthetic=True, generated_at=FIXED, source_note="demo",
                        calibration_ece=0.031)
    return out


def test_demo_report_is_a_multi_page_pdf_with_every_section(demo_pdf):
    assert demo_pdf.read_bytes()[:5] == b"%PDF-"
    assert len(PdfReader(str(demo_pdf)).pages) >= 3
    text = text_of(demo_pdf)
    for heading in ("1. Executive summary", "2. Risk matrix", "3. Triage queue", "4. MITRE ATT&CK mapping",
                    "5. Affected controls", "7. What flows cannot tell you", "8. Evidence status and limitations"):
        assert heading in text, heading


def test_banners_and_honest_status_are_present(demo_pdf):
    text = text_of(demo_pdf)
    assert "SYNTHETIC DEMO DATA" in text and "DECLARED" in text
    # the draft banner follows the recorded review state of the mapping, whatever it is
    complete = risk.review_status()["state"] == "complete"
    assert ("DRAFT" not in text) if complete else ("DRAFT" in text)
    assert "measured ECE 0.031" in text


def test_report_numbers_match_the_scoring_engine():
    frame = make_demo_incidents()
    scored = risk.score_incidents(frame)
    alerts = scored[scored["noisy_or"] >= 0.5]
    out = io.BytesIO()
    report.build_report(frame, out, generated_at=FIXED)
    text = "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(out.getvalue())).pages)
    assert f"{len(frame):,} host/time windows" in text
    assert f"{len(alerts):,} were raised" in text


def test_ips_are_masked_by_default_and_shown_on_request(tmp_path):
    frame = make_demo_incidents()
    masked = tmp_path / "m.pdf"
    report.build_report(frame, masked, generated_at=FIXED)
    text = text_of(masked)
    assert "172.16.0.x" in text and "172.16.0.1 " not in text
    shown = tmp_path / "s.pdf"
    report.build_report(frame, shown, generated_at=FIXED, mask_ips=False)
    assert "172.16.0.1" in text_of(shown)


def test_hostile_upload_strings_do_not_break_or_inject(tmp_path):
    frame = pd.DataFrame({
        "src_ip": ["=cmd|' /C calc'!A0", "<b>evil</b>", "10.0.0.5"],
        "window_start": ["2017-07-05 10:00", "not a date", "2017-07-05 10:05"],
        "family": ["<para>X</para>", "PortScan&Co\x00", "DoS"],
        "noisy_or": [0.9, 0.8, 0.95],
    })
    out = tmp_path / "h.pdf"
    report.build_report(frame, out, generated_at=FIXED)
    text = text_of(out)
    assert "<b>evil</b>" in text            # shown literally, not interpreted as markup
    assert "(unmapped)" in text             # unknown family is visible, not silent
    assert "10.0.0.x" in text


def test_non_latin_text_does_not_crash(tmp_path):
    arabic = "".join(chr(code) for code in (0x647, 0x62C, 0x648, 0x645))  # non-Latin text
    frame = pd.DataFrame({"src_ip": ["10.0.0.5"], "family": [arabic], "noisy_or": [0.9]})
    out = tmp_path / "ar.pdf"
    report.build_report(frame, out, generated_at=FIXED)
    assert out.read_bytes()[:5] == b"%PDF-"


@pytest.mark.parametrize("frame", [
    pd.DataFrame({"family": [None, "BENIGN"], "noisy_or": [0.9, 0.9]}),
    pd.DataFrame({"family": ["DoS"], "noisy_or": [0.1]}),
    pd.DataFrame({"family": pd.Series([], dtype=object), "noisy_or": pd.Series([], dtype=float)}),
])
def test_report_without_incidents_still_builds(tmp_path, frame):
    out = tmp_path / "e.pdf"
    report.build_report(frame, out, generated_at=FIXED)
    assert "Nothing to triage" in text_of(out) or "nothing to triage" in text_of(out)


def test_report_is_reproducible(tmp_path):
    frame = make_demo_incidents()
    a, b = tmp_path / "a.pdf", tmp_path / "b.pdf"
    report.build_report(frame, a, generated_at=FIXED)
    report.build_report(frame, b, generated_at=FIXED)
    assert a.read_bytes() == b.read_bytes()


def test_missing_verification_file_is_reported_as_not_verified(tmp_path):
    out = tmp_path / "v.pdf"
    report.build_report(make_demo_incidents(), out, generated_at=FIXED, verification_path=tmp_path / "none.json")
    text = text_of(out)
    assert "NOT VERIFIED" in text and "RAN, ATT&CK" not in text


def test_explanations_section_is_optional_and_flags_disputes(tmp_path):
    out = tmp_path / "x.pdf"
    report.build_report(make_demo_incidents(), out, generated_at=FIXED,
                        explanations={"PortScan": {"features": [("port group", 0.41)], "status": "disputed"}})
    text = text_of(out)
    assert "Explainability" in text and "disputed" in text
    plain = tmp_path / "y.pdf"
    report.build_report(make_demo_incidents(), plain, generated_at=FIXED)
    assert "Explainability" not in text_of(plain)


def test_bad_input_is_rejected_clearly(tmp_path):
    with pytest.raises(ValueError):
        report.build_report(pd.DataFrame({"x": [1]}), tmp_path / "b.pdf")
    with pytest.raises(ValueError):
        report.build_report(make_demo_incidents(), tmp_path / "b.pdf", min_probability=1.5)


def test_cli_demo_and_error_paths(tmp_path, capsys):
    out = tmp_path / "cli.pdf"
    assert report.main(["--demo", "--out", str(out)]) == 0 and out.exists()
    csv = tmp_path / "inc.csv"
    make_demo_incidents().to_csv(csv, index=False)
    assert report.main(["--incidents", str(csv), "--out", str(tmp_path / "c2.pdf")]) == 0
    assert report.main(["--incidents", str(csv), "--max-mb", "0.000001", "--out", str(tmp_path / "c3.pdf")]) == 2
    assert "larger than" in capsys.readouterr().err
    assert report.main(["--incidents", str(tmp_path / "missing.csv"), "--out", str(tmp_path / "c4.pdf")]) == 2
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b\n1,2\n", encoding="utf-8")
    assert report.main(["--incidents", str(bad), "--out", str(tmp_path / "c5.pdf")]) == 2


def test_report_on_a_large_table_is_fast(tmp_path):
    import time

    import numpy as np
    rng = np.random.default_rng(3)
    names = np.array(list(risk.load_mapping()), dtype=object)
    n = 300_000
    frame = pd.DataFrame({"family": rng.choice(names, n), "noisy_or": rng.uniform(0, 1, n),
                          "src_ip": rng.choice(np.array([f"10.0.{i}.5" for i in range(50)]), n)})
    start = time.perf_counter()
    report.build_report(frame, tmp_path / "big.pdf", generated_at=FIXED)
    assert time.perf_counter() - start < 20  # generous bound for slow CI machines; typically ~1 s


def test_host_count_counts_real_hosts_not_masked_labels(tmp_path):
    """Masking shows 10.0.0.x for both hosts; the report must still say 3 hosts, not 1."""
    inc = pd.DataFrame({"src_ip": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.3"],
                        "window_start": pd.to_datetime(["2026-01-01 10:00"] * 4),
                        "noisy_or": [0.95, 0.9, 0.8, 0.7], "family": ["DoS"] * 4, "n_flows": [5, 5, 5, 5]})
    out = tmp_path / "h.pdf"
    report.build_report(inc, out, generated_at=FIXED, mask_ips=True)
    assert "3 distinct hosts" in text_of(out).replace("\n", " ")
