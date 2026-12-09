"""Tests for sentinelx_grc.handoff_eval. The mini hand-off folder is SYNTHETIC and built by the test: it checks the
logic of the checks and the window arithmetic, it is not a result about any real model."""
import json

import numpy as np
import pandas as pd
import pytest

from sentinelx_grc import handoff_eval, pipeline

ROWS = [  # src_ip, time, score, P(DoS), true family, predicted family
    ("1.1.1.1", "2024-01-01 10:00:10", 0.95, 0.90, "DoS", "DoS"),
    ("1.1.1.1", "2024-01-01 10:01:00", 0.95, 0.90, "DoS", "DoS"),
    ("2.2.2.2", "2024-01-01 10:00:20", 0.90, 0.80, "BENIGN", "DoS"),      # benign window that gets flagged
    ("3.3.3.3", "2024-01-01 10:00:30", 0.01, 0.01, "BENIGN", "BENIGN"),
    ("4.4.4.4", "2024-01-01 10:00:40", 0.30, 0.20, "DoS", "BENIGN"),      # attack window that is not flagged
]


def make_folder(path, facts=True):
    d = path / "mini"
    d.mkdir()
    flows = pd.DataFrame({"src_ip": [r[0] for r in ROWS], "timestamp": [r[1] for r in ROWS],
                          "score": [r[2] for r in ROWS], "proba_BENIGN": [1 - r[3] for r in ROWS],
                          "proba_DoS": [r[3] for r in ROWS]})
    flows.to_csv(d / "mini_test_flows.csv", index=False)
    truth = pd.DataFrame({"row_id": range(len(ROWS)), "family": [r[4] for r in ROWS],
                          "predicted_family": ["DoS" if r[3] > 0.5 else "BENIGN" for r in ROWS],
                          "sampling_weight": 1.0, "is_attack": [int(r[4] != "BENIGN") for r in ROWS]})
    truth.to_csv(d / "mini_test_flows_truth.csv", index=False)
    if facts:
        first = handoff_eval.evaluate(d)["recomputed_from_files"]
        (d / "handoff_facts.json").write_text(json.dumps({
            "n_flows": first["n_flows"], "family_accuracy": first["family_accuracy"],
            "family_accuracy_weighted": first["family_accuracy_weighted"],
            "argmax_agreement": first["argmax_agreement"], "calibration": {"ece_weighted": first["ece_weighted"]},
            "families_absent_from_test": ["Heartbleed"]}))
    return d


def test_ece_of_a_known_case():
    s, y, w = np.array([0.9, 0.9]), np.array([1.0, 1.0]), np.array([1.0, 1.0])
    assert handoff_eval._weighted_ece(s, y, w) == pytest.approx(0.1)
    assert handoff_eval._weighted_ece(np.array([0.9, 0.9]), np.array([1.0, 0.0]), w) == pytest.approx(0.4)


def test_window_arithmetic_on_a_hand_made_case(tmp_path):
    res = handoff_eval.evaluate(make_folder(tmp_path))
    w = res["windows"]
    assert w["total"] == 4 and w["flagged"] == 2
    assert w["flagged_with_attack_flow"] == 1 and w["flagged_without_attack_flow"] == 1
    assert w["attack_windows"] == 2 and w["attack_windows_not_flagged"] == 1
    assert w["family_agreement_in_flagged_attack_windows"] == {"agree": 1, "of": 1}
    assert res["recomputed_from_files"]["family_accuracy"] == pytest.approx(0.6)
    assert res["recomputed_from_files"]["argmax_agreement"] == 1.0
    assert res["caveats"] and "weighted sample" in res["caveats"][0]


def test_stated_numbers_are_compared_with_the_files(tmp_path):
    d = make_folder(tmp_path)
    assert all(handoff_eval.evaluate(d)["stated_numbers_match"].values())
    facts = json.loads((d / "handoff_facts.json").read_text())
    facts["family_accuracy"] = 0.99                                    # the AI side's number is wrong
    (d / "handoff_facts.json").write_text(json.dumps(facts))
    assert handoff_eval.evaluate(d)["stated_numbers_match"]["family_accuracy"] is False


def test_main_exit_code_reports_a_mismatch_and_writes_the_json(tmp_path, capsys):
    d = make_folder(tmp_path)
    out = tmp_path / "o.json"
    assert handoff_eval.main(["--folder", str(d), "--out", str(out)]) == 0 and out.exists()
    facts = json.loads((d / "handoff_facts.json").read_text())
    facts["n_flows"] = 999
    (d / "handoff_facts.json").write_text(json.dumps(facts))
    assert handoff_eval.main(["--folder", str(d), "--out", str(out), "--force"]) == 1
    assert "do NOT match" in capsys.readouterr().out


def test_misaligned_truth_file_is_refused(tmp_path):
    d = make_folder(tmp_path)
    t = pd.read_csv(d / "mini_test_flows_truth.csv")
    t["row_id"] = t["row_id"][::-1].to_numpy()
    t.to_csv(d / "mini_test_flows_truth.csv", index=False)
    with pytest.raises(pipeline.PipelineError, match="line up"):
        handoff_eval.evaluate(d)


def test_missing_files_and_existing_output_are_reported_not_crashed(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert handoff_eval.main(["--folder", str(empty), "--out", str(tmp_path / "o.json")]) == 2
    d = make_folder(tmp_path)
    out = tmp_path / "o.json"
    out.write_text("keep")
    assert handoff_eval.main(["--folder", str(d), "--out", str(out)]) == 2 and out.read_text() == "keep"