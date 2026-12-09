"""Tests for sentinelx_grc.pipeline. ALL DATA IS SYNTHETIC and built by the test (logic checks, not results)."""
import numpy as np
import pandas as pd
import pytest

from sentinelx_grc import limits, pipeline, ui


def write_flows(path, rows, extra=None):
    df = pd.DataFrame(rows, columns=["src_ip", "timestamp", "score", "proba_BENIGN", "proba_DoS", "proba_PortScan"])
    if extra is not None:
        df = df.assign(**extra)
    df.to_csv(path, index=False)
    return path


GOOD = [
    ("1.1.1.1", "2024-01-01 10:00:10", 0.95, 0.1, 0.9, 0.0),
    ("1.1.1.1", "2024-01-01 10:00:20", 0.95, 0.1, 0.9, 0.0),
    ("3.3.3.3", "2024-01-01 10:00:30", 0.30, 0.3, 0.0, 0.7),
    ("3.3.3.3", "2024-01-01 10:06:00", 0.01, 0.9, 0.05, 0.05),
]


def test_flows_to_incidents_matches_the_noisy_or_formula(tmp_path):
    out = tmp_path / "inc.csv"
    df = pipeline.run(write_flows(tmp_path / "f.csv", GOOD), out)
    row = df[df["src_ip"] == "1.1.1.1"].iloc[0]
    assert row["n_flows"] == 2 and row["predicted_family"] == "DoS"
    assert row["noisy_or"] == pytest.approx(1 - (1 - 0.95) ** 2)
    low = df[(df["src_ip"] == "3.3.3.3") & (df["window_start"] == "2024-01-01 10:05:00")].iloc[0]
    assert low["noisy_or"] == 0.0 and low["predicted_family"] == "Unknown_Anomaly"   # below the floor
    assert out.exists() and "family" not in pd.read_csv(out).columns


def test_output_is_accepted_by_the_upload_path_and_the_panel(tmp_path):
    out = tmp_path / "inc.csv"
    pipeline.run(write_flows(tmp_path / "f.csv", GOOD), out)
    table = limits.read_incidents_csv(out.name, out.read_bytes())
    data = ui.panel_data(table)
    assert data["family_source"] == "predicted"


def test_merge_keeps_the_ai_sides_table_and_adds_only_the_family(tmp_path):
    flows = write_flows(tmp_path / "f.csv", GOOD)
    theirs = pd.DataFrame({"src_ip": ["1.1.1.1", "3.3.3.3", "3.3.3.3"],
                           "window_start": ["2024-01-01 10:00:00", "2024-01-01 10:00:00", "2024-01-01 10:05:00"],
                           "n_flows": [2, 1, 1], "noisy_or": [0.99, 0.30, 0.0], "mean_score": [0.9, 0.3, 0.01],
                           "family": ["DoS", "PortScan", None]})
    inc = tmp_path / "theirs.csv"
    theirs.to_csv(inc, index=False)
    df = pipeline.run(flows, tmp_path / "m.csv", incidents_path=inc)
    assert list(df["noisy_or"]) == [0.99, 0.30, 0.0] and "mean_score" in df.columns
    assert {"predicted_family", "family_confidence", "family"} <= set(df.columns)   # their ground truth stays in its own column


def test_timezone_aware_timestamps_are_converted_to_utc(tmp_path):
    rows = [("1.1.1.1", "2024-01-01T12:00:10+02:00", 0.9, 0.1, 0.9, 0.0)]
    df = pipeline.run(write_flows(tmp_path / "f.csv", rows), tmp_path / "o.csv")
    assert df.loc[0, "window_start"] == "2024-01-01 10:00:00"


def test_formula_in_ip_cell_is_neutralised_in_the_output(tmp_path):
    rows = [('=HYPERLINK("http://x.invalid","a")', "2024-01-01 10:00:10", 0.9, 0.1, 0.9, 0.0)]
    out = tmp_path / "o.csv"
    pipeline.run(write_flows(tmp_path / "f.csv", rows), out)
    assert out.read_text(encoding="utf-8").splitlines()[1].startswith("\"'=")   # CSV quotes the cell; the ' is inside


def test_existing_output_is_not_overwritten_without_force(tmp_path):
    out = tmp_path / "o.csv"
    out.write_text("keep me")
    flows = write_flows(tmp_path / "f.csv", GOOD)
    with pytest.raises(pipeline.PipelineError, match="--force"):
        pipeline.run(flows, out)
    assert out.read_text() == "keep me"
    pipeline.run(flows, out, force=True)
    assert out.read_text() != "keep me"


@pytest.mark.parametrize("make, message", [
    (lambda p: p.with_name("f.txt"), "must be a .csv"),
    (lambda p: p.with_name("missing.csv"), "not found"),
])
def test_bad_paths_are_refused(tmp_path, make, message):
    path = write_flows(tmp_path / "f.csv", GOOD)
    target = make(path)
    if target.suffix == ".txt":
        target.write_text("x")
    with pytest.raises(pipeline.PipelineError, match=message):
        pipeline.run(target, tmp_path / "o.csv")


def test_binary_content_is_refused(tmp_path):
    f = tmp_path / "f.csv"
    f.write_bytes(b"PK\x03\x04" + b"0" * 100)
    with pytest.raises(pipeline.PipelineError, match="not plain text"):
        pipeline.run(f, tmp_path / "o.csv")


@pytest.mark.parametrize("drop, message", [("score", "no column 'score'"), ("src_ip", "no column 'src_ip'"),
                                           ("timestamp", "no column 'timestamp'")])
def test_missing_columns_are_named(tmp_path, drop, message):
    f = write_flows(tmp_path / "f.csv", GOOD)
    pd.read_csv(f).drop(columns=[drop]).to_csv(f, index=False)
    with pytest.raises(pipeline.PipelineError, match=message):
        pipeline.run(f, tmp_path / "o.csv")


def test_needs_two_class_columns(tmp_path):
    f = write_flows(tmp_path / "f.csv", GOOD)
    pd.read_csv(f).drop(columns=["proba_DoS", "proba_PortScan"]).to_csv(f, index=False)
    with pytest.raises(pipeline.PipelineError, match="at least two"):
        pipeline.run(f, tmp_path / "o.csv")


@pytest.mark.parametrize("col, value, message", [("score", 1.5, "score"), ("proba_DoS", 2.0, "outside"),
                                                 ("timestamp", "not a time", "not timestamps"),
                                                 ("score", "abc", "numeric")])
def test_bad_values_are_refused_with_a_clear_message(tmp_path, col, value, message):
    f = write_flows(tmp_path / "f.csv", GOOD)
    df = pd.read_csv(f)
    df[col] = df[col].astype(object)
    df.loc[0, col] = value
    df.to_csv(f, index=False)
    with pytest.raises(pipeline.PipelineError, match=message):
        pipeline.run(f, tmp_path / "o.csv")


def test_benign_label_must_exist_among_the_classes(tmp_path):
    with pytest.raises(pipeline.PipelineError, match="benign label"):
        pipeline.run(write_flows(tmp_path / "f.csv", GOOD), tmp_path / "o.csv", benign_label="NORMAL")


def test_main_returns_2_and_prints_a_message_on_bad_input(tmp_path, capsys):
    code = pipeline.main(["--flows", str(tmp_path / "nope.csv"), "--out", str(tmp_path / "o.csv")])
    assert code == 2 and "error:" in capsys.readouterr().err


def test_main_success_prints_counts(tmp_path, capsys):
    f = write_flows(tmp_path / "f.csv", GOOD)
    assert pipeline.main(["--flows", str(f), "--out", str(tmp_path / "o.csv")]) == 0
    assert "predicted_family counts" in capsys.readouterr().out


def test_window_option_changes_the_grouping(tmp_path):
    f = write_flows(tmp_path / "f.csv", GOOD)
    five = pipeline.run(f, tmp_path / "a.csv", window="5min")
    hour = pipeline.run(f, tmp_path / "b.csv", window="1h")
    assert len(hour) < len(five) and np.isclose(hour["n_flows"].sum(), len(GOOD))


@pytest.mark.parametrize("raw", ["03/07/2017 12:52:14", "7/7/2017 3:30", "07/07/2017 10:00"])
def test_ambiguous_slash_dates_are_refused_not_guessed(tmp_path, raw):
    rows = [("1.1.1.1", raw, 0.9, 0.1, 0.9, 0.0)]
    with pytest.raises(pipeline.PipelineError, match="slash dates"):
        pipeline.run(write_flows(tmp_path / "f.csv", rows), tmp_path / "o.csv")


def test_iso_dates_with_and_without_offset_are_still_accepted(tmp_path):
    rows = [("1.1.1.1", "2017-07-03 09:15:00", 0.9, 0.1, 0.9, 0.0),
            ("1.1.1.1", "2017-07-03T09:16:00Z", 0.9, 0.1, 0.9, 0.0)]
    assert len(pipeline.run(write_flows(tmp_path / "f.csv", rows), tmp_path / "o.csv")) == 1