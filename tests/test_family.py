"""Tests for sentinelx_grc.family. ALL DATA HERE IS SYNTHETIC and built by the test: it checks the logic,
it is not a result about any real model or dataset."""
import numpy as np
import pandas as pd
import pytest

from sentinelx_grc import adapter, risk
from sentinelx_grc.family import UNKNOWN, attach_predictions, predict_families

CLASSES = ["BENIGN", "DoS", "PortScan", "BruteForce"]


def flows(rows):
    """rows: (src_ip, timestamp, attack_score, {class: prob}) -> (flows df, proba matrix)."""
    df = pd.DataFrame({"src_ip": [r[0] for r in rows], "timestamp": pd.to_datetime([r[1] for r in rows]),
                       "score": [r[2] for r in rows]})
    p = np.zeros((len(rows), len(CLASSES)))
    for i, r in enumerate(rows):
        for c, v in r[3].items():
            p[i, CLASSES.index(c)] = v
    return df, p


def run(rows, **kw):
    df, p = flows(rows)
    return predict_families(df, p, CLASSES, score_col="score", **kw)


def test_majority_family_wins_inside_a_window():
    out = run([
        ("1.1.1.1", "2024-01-01 10:00:10", 0.9, {"DoS": 0.8, "BENIGN": 0.2}),
        ("1.1.1.1", "2024-01-01 10:01:00", 0.9, {"DoS": 0.7, "PortScan": 0.2, "BENIGN": 0.1}),
        ("1.1.1.1", "2024-01-01 10:02:00", 0.6, {"PortScan": 0.9, "BENIGN": 0.1}),
    ])
    assert len(out) == 1
    assert out.loc[0, "predicted_family"] == "DoS"
    assert 0 < out.loc[0, "family_confidence"] <= 1
    assert abs(sum(out.loc[0, "family_probs"].values()) - 1.0) < 1e-9


def test_windows_split_by_ip_and_by_time_like_build_windows():
    out = run([
        ("1.1.1.1", "2024-01-01 10:04:59", 0.9, {"DoS": 1.0}),
        ("1.1.1.1", "2024-01-01 10:05:00", 0.9, {"PortScan": 1.0}),   # next 5 min window
        ("2.2.2.2", "2024-01-01 10:04:59", 0.9, {"BruteForce": 1.0}),  # other IP
    ])
    got = {(r.src_ip, r.window_start.strftime("%H:%M")): r.predicted_family for r in out.itertuples()}
    assert got == {("1.1.1.1", "10:00"): "DoS", ("1.1.1.1", "10:05"): "PortScan", ("2.2.2.2", "10:00"): "BruteForce"}


def test_benign_class_never_becomes_the_family():
    out = run([("1.1.1.1", "2024-01-01 10:00:00", 0.9, {"BENIGN": 0.9, "DoS": 0.1})])
    assert out.loc[0, "predicted_family"] == "DoS"


def test_many_tiny_scores_do_not_decide_the_family():
    rows = [("1.1.1.1", "2024-01-01 10:00:00", 0.9, {"DoS": 1.0})]
    rows += [("1.1.1.1", "2024-01-01 10:01:00", 0.01, {"PortScan": 1.0})] * 500   # below the 0.05 floor
    assert run(rows).loc[0, "predicted_family"] == "DoS"


def test_window_with_only_scores_below_floor_is_unknown_anomaly():
    out = run([("1.1.1.1", "2024-01-01 10:00:00", 0.01, {"DoS": 1.0})])
    assert out.loc[0, "predicted_family"] == UNKNOWN
    assert out.loc[0, "family_confidence"] == 0.0 and out.loc[0, "family_probs"] == {}


def test_min_confidence_turns_a_split_decision_into_unknown_but_keeps_the_distribution():
    rows = [("1.1.1.1", "2024-01-01 10:00:00", 0.9, {"DoS": 0.5, "PortScan": 0.5})]
    assert run(rows).loc[0, "predicted_family"] in ("DoS", "PortScan")
    out = run(rows, min_confidence=0.6)
    assert out.loc[0, "predicted_family"] == UNKNOWN
    assert set(out.loc[0, "family_probs"]) == {"DoS", "PortScan"}


def test_with_probs_false_drops_the_distribution_column():
    assert "family_probs" not in run([("1.1.1.1", "2024-01-01 10:00:00", 0.9, {"DoS": 1.0})], with_probs=False)


def test_does_not_modify_its_inputs():
    df, p = flows([("1.1.1.1", "2024-01-01 10:00:00", 0.9, {"DoS": 1.0})])
    df0, p0 = df.copy(), p.copy()
    predict_families(df, p, CLASSES, score_col="score")
    pd.testing.assert_frame_equal(df, df0)
    assert np.array_equal(p, p0)


@pytest.mark.parametrize("mutate, message", [
    (lambda df, p, c: (df, p[:, :3], c), "shape"),
    (lambda df, p, c: (df, p, ["X", "DoS", "PortScan", "BruteForce"]), "benign label"),
    (lambda df, p, c: (df, p, ["BENIGN", "DoS", "DoS", "BruteForce"]), "unique"),
    (lambda df, p, c: (df, np.where(p == 1.0, np.nan, p), c), "NaN"),
    (lambda df, p, c: (df, p * 2, c), "outside"),
    (lambda df, p, c: (df.assign(score=[1.5]), p, c), "score"),
    (lambda df, p, c: (df.assign(score=[np.nan]), p, c), "score"),
    (lambda df, p, c: (df.drop(columns=["src_ip"]), p, c), "src_ip"),
])
def test_bad_inputs_are_refused(mutate, message):
    df, p = flows([("1.1.1.1", "2024-01-01 10:00:00", 0.9, {"DoS": 1.0})])
    df, p, classes = mutate(df, p, list(CLASSES))
    with pytest.raises(ValueError, match=message):
        predict_families(df, p, classes, score_col="score")


def test_bad_min_confidence_is_refused():
    with pytest.raises(ValueError, match="min_confidence"):
        run([("1.1.1.1", "2024-01-01 10:00:00", 0.9, {"DoS": 1.0})], min_confidence=1.5)


def test_end_to_end_flows_to_scored_register_without_ground_truth():
    """flows -> windows (noisy-OR as in the team's contract) -> predicted family -> adapter -> risk score."""
    df, p = flows([
        ("1.1.1.1", "2024-01-01 10:00:10", 0.95, {"DoS": 0.9, "BENIGN": 0.1}),
        ("1.1.1.1", "2024-01-01 10:00:20", 0.95, {"DoS": 0.9, "BENIGN": 0.1}),
        ("3.3.3.3", "2024-01-01 10:00:30", 0.30, {"PortScan": 0.7, "BENIGN": 0.3}),
    ])
    df["window_start"] = df["timestamp"].dt.floor("5min")
    windows = (df.assign(lq=np.log1p(-df["score"].clip(upper=1 - 1e-12)))
               .groupby(["src_ip", "window_start"], sort=False)
               .agg(n_flows=("score", "size"), lq=("lq", "sum")).reset_index())
    windows["noisy_or"] = 1 - np.exp(windows.pop("lq"))
    merged = attach_predictions(windows, predict_families(df, p, CLASSES, score_col="score"))
    assert "family" not in merged.columns            # nothing from ground truth got in
    table = adapter.prepare(merged, predicted_family_col="predicted_family")
    scored = risk.score_incidents(table)
    by_ip = scored.set_index("src_ip")
    assert by_ip.loc["1.1.1.1", "mapping_key"] == "DoS" and by_ip.loc["3.3.3.3", "mapping_key"] == "PortScan"
    assert by_ip.loc["1.1.1.1", "risk_score"] >= by_ip.loc["3.3.3.3", "risk_score"]
    ranged = adapter.attach_risk_range(scored.assign(risk_score=scored["risk_score"]), "family_probs")
    assert ranged["risk_low"].notna().all() and (ranged["risk_low"] <= ranged["risk_high"]).all()


def test_attach_predictions_fails_when_a_window_has_no_prediction():
    df, p = flows([("1.1.1.1", "2024-01-01 10:00:00", 0.9, {"DoS": 1.0})])
    preds = predict_families(df, p, CLASSES, score_col="score")
    windows = pd.DataFrame({"src_ip": ["1.1.1.1", "9.9.9.9"],
                            "window_start": pd.to_datetime(["2024-01-01 10:00:00"] * 2), "noisy_or": [0.9, 0.9]})
    with pytest.raises(ValueError, match="no prediction"):
        attach_predictions(windows, preds)