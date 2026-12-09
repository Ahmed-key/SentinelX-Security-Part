import numpy as np
import pandas as pd
import pytest

from sentinelx_grc import adapter, risk


def table(**extra):
    df = pd.DataFrame({"family": ["DoS", "PortScan", None], "noisy_or": [0.9, 0.6, 0.1],
                       "src_ip": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                       "window_start": pd.to_datetime(["2017-07-05"] * 3), "n_flows": [10, 5, 1]})
    for k, v in extra.items():
        df[k] = v
    return df


def test_serving_without_predicted_family_refuses_ground_truth():
    with pytest.raises(ValueError, match="ground truth"):
        adapter.prepare(table())


def test_serving_uses_predicted_family_and_marks_source():
    out = adapter.prepare(table(pred=["Botnet", "DoS", None]), predicted_family_col="pred")
    assert list(out["family"][:2]) == ["Botnet", "DoS"] and out.attrs["family_source"] == "predicted"


def test_evaluation_mode_marks_ground_truth():
    assert adapter.prepare(table(), evaluation=True).attrs["family_source"] == "ground_truth"


@pytest.mark.parametrize("bad", [[-0.1, 0.5, 0.2], [1.2, 0.5, 0.2], [np.inf, 0.5, 0.2]])
def test_contract_rejects_bad_probabilities(bad):
    df = table()
    df["noisy_or"] = bad
    assert adapter.contract_problems(df)
    with pytest.raises(ValueError):
        adapter.prepare(df, evaluation=True)


def test_missing_columns_are_named():
    problems = adapter.contract_problems(table().drop(columns=["src_ip", "window_start"]))
    assert any("src_ip" in p for p in problems) and any("window_start" in p for p in problems)


def test_non_numeric_probability_is_reported():
    df = table()
    df["noisy_or"] = ["0.9", "abc", "0.1"]
    assert any("non-numeric" in p for p in adapter.contract_problems(df))


def test_risk_range_for_top_rows_only():
    df = adapter.prepare(table(pred=["PortScan", "DoS", None],
                               dist=[{"PortScan": 0.5, "Infiltration": 0.5}, {"DoS": 1.0}, None]),
                         predicted_family_col="pred")
    scored = risk.score_incidents(df)
    ranged = adapter.attach_risk_range(scored, "dist", top_n=1)
    assert ranged["risk_high"].notna().sum() == 1
    full = adapter.attach_risk_range(scored, "dist", top_n=10)
    first = full.iloc[0]
    assert first["risk_low"] <= first["risk_high"]


def test_risk_range_missing_column():
    with pytest.raises(ValueError):
        adapter.attach_risk_range(pd.DataFrame({"risk_score": [1], "noisy_or": [0.5]}), "nope")