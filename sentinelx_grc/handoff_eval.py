"""Check and measure the AI side's hand-off folder (test-split flows + truth + their stated numbers).

    python -m sentinelx_grc.handoff_eval --folder security_handoff_cic_ids2017 --out docs/grc/handoff_cic.json

What it does, in this order:
  1. Re-computes the numbers the AI side states (family accuracy, argmax agreement, calibration error, confusion counts)
     from the files themselves and reports whether they match. Nothing is taken on trust.
  2. Runs the same path the product uses (flows -> windows -> predicted family -> risk register) and compares the
     predicted family of every flagged window with the true attack family inside that window.

Everything written is MEASURED on the files given. The hand-off flows are a WEIGHTED SAMPLE of the real traffic, so
counts of windows and flows are not operational volumes; the output says so in `caveats`. No number is typed by hand.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from . import pipeline, ui

KEY, TS, SCORE = "src_ip", "timestamp", "score"
TRUTH_COLS = ["row_id", "family", "predicted_family", "sampling_weight", "is_attack"]


def _weighted_ece(score: np.ndarray, y: np.ndarray, w: np.ndarray, bins: int = 10) -> float:
    idx = np.minimum((score * bins).astype(int), bins - 1)
    total = 0.0
    for k in range(bins):
        m = idx == k
        if m.any():
            total += w[m].sum() * abs(np.average(score[m], weights=w[m]) - np.average(y[m], weights=w[m]))
    return float(total / w.sum())


def _find(folder: Path, suffix: str) -> Path:
    hits = sorted(folder.glob(f"*{suffix}"))
    if len(hits) != 1:
        raise pipeline.PipelineError(f"expected exactly one '*{suffix}' file in {folder.name}, found {len(hits)}")
    return hits[0]


def evaluate(folder: str | Path, *, window: str = "5min", floor: float = 0.05, threshold: float = 0.5) -> dict:
    folder = Path(folder)
    flows_path, truth_path = _find(folder, "_test_flows.csv"), _find(folder, "_test_flows_truth.csv")
    flows, proba, classes = pipeline.read_flows(flows_path, score_col=SCORE, key=KEY, ts_col=TS)
    pipeline._check_csv_path(truth_path, "truth file")
    truth = pd.read_csv(truth_path, usecols=TRUTH_COLS)
    if len(truth) != len(flows) or not (truth["row_id"].to_numpy() == np.arange(len(flows))).all():
        raise pipeline.PipelineError("truth file rows do not line up with the flows file (row_id)")

    score = flows[SCORE].to_numpy(dtype="float64")
    w = truth["sampling_weight"].to_numpy(dtype="float64")
    y = truth["is_attack"].to_numpy(dtype="float64")
    pred = np.array(classes, dtype=object)[proba.argmax(axis=1)]
    correct = (truth["family"] == truth["predicted_family"]).to_numpy()
    recomputed = {
        "n_flows": len(flows),
        "family_accuracy": round(float(correct.mean()), 6),
        "family_accuracy_weighted": round(float(np.average(correct, weights=w)), 6),
        "argmax_agreement": round(float((pred == truth["predicted_family"].to_numpy()).mean()), 6),
        "proba_rows_sum_to_one_max_deviation": float(np.abs(proba.sum(axis=1) - 1).max()),
        "ece_weighted": round(_weighted_ece(score, y, w), 6),
    }
    stated, checks = {}, {}
    facts = folder / "handoff_facts.json"
    if facts.exists():
        stated = json.loads(facts.read_text(encoding="utf-8"))
        pairs = {"n_flows": stated.get("n_flows"), "family_accuracy": stated.get("family_accuracy"),
                 "family_accuracy_weighted": stated.get("family_accuracy_weighted"),
                 "argmax_agreement": stated.get("argmax_agreement"),
                 "ece_weighted": (stated.get("calibration") or {}).get("ece_weighted")}
        for name, value in pairs.items():
            checks[name] = bool(value is not None and abs(float(value) - recomputed[name]) < 5e-6)
    cm_path = folder / "confusion_family_counts.csv"
    if cm_path.exists():
        cm = pd.read_csv(cm_path, index_col=0)
        rc = pd.crosstab(truth["family"], truth["predicted_family"]).reindex(index=cm.index, columns=cm.columns, fill_value=0)
        checks["confusion_counts"] = bool((rc.to_numpy() == cm.to_numpy()).all())

    # product path: windows, predicted family, register
    wins = pipeline.build_windows(flows, score_col=SCORE, key=KEY, ts_col=TS, window=window, floor=floor)
    preds = pipeline.family.predict_families(flows, proba, classes, score_col=SCORE, key=KEY, ts_col=TS,
                                             window=window, floor=floor, with_probs=False)
    table = pipeline.family.attach_predictions(wins, preds, key=KEY)
    flows_t = flows[[KEY, TS]].assign(true_family=truth["family"].to_numpy())
    flows_t["window_start"] = pd.to_datetime(flows_t[TS]).dt.floor(window)
    attack = flows_t[flows_t["true_family"] != "BENIGN"]
    true_fam = attack.groupby([KEY, "window_start"], sort=False)["true_family"].agg(lambda s: s.value_counts().index[0])
    merged = table.merge(true_fam.rename("true_family").reset_index(), on=[KEY, "window_start"], how="left")
    flagged = merged[merged["noisy_or"] >= threshold]
    attack_windows = merged[merged["true_family"].notna()]
    tp = flagged[flagged["true_family"].notna()]
    fp = flagged[flagged["true_family"].isna()]
    missed = attack_windows[attack_windows["noisy_or"] < threshold]
    agree = int((tp["predicted_family"] == tp["true_family"]).sum())

    out_table = table.assign(window_start=table["window_start"].dt.strftime("%Y-%m-%d %H:%M:%S"))
    levels = ui.panel_data(out_table, min_probability=threshold)["counts"]
    return {
        "label": "MEASURED on the AI side's test-split hand-off; the flows are a weighted sample, not operational traffic",
        "folder": folder.name, "window": window, "floor": floor, "flag_threshold": threshold,
        "recomputed_from_files": recomputed, "stated_by_ai_side": {k: v for k, v in stated.items()
                                                                  if k in ("generated_utc", "family_accuracy",
                                                                           "family_accuracy_weighted",
                                                                           "families_absent_from_test")},
        "stated_numbers_match": checks,
        "windows": {
            "total": len(merged), "flagged": len(flagged),
            "flagged_with_attack_flow": len(tp), "flagged_without_attack_flow": len(fp),
            "attack_windows": len(attack_windows), "attack_windows_not_flagged": len(missed),
            "family_agreement_in_flagged_attack_windows": {"agree": agree, "of": len(tp)},
            "flagged_by_predicted_family": {str(k): int(v) for k, v in flagged["predicted_family"].value_counts().items()},
            "flagged_distinct_hosts": int(flagged[KEY].nunique()),
            "flagged_top_host": (str(flagged[KEY].value_counts().index[0]) if len(flagged) else None),
            "flagged_top_host_windows": (int(flagged[KEY].value_counts().iloc[0]) if len(flagged) else 0),
        },
        "register_levels": levels,
        "caveats": [
            ("The flows are a weighted sample: small classes are over-represented and consecutive flows are missing, "
             "so window counts and flow counts are not operational volumes and the flagged-window counts do not "
             "transfer to live traffic."),
            ("The family seen in a window is the most common true family among its attack flows, as in the team's "
             "build_windows; a window that mixes families is counted once."),
            "src_ip is the raw Source IP of the flow record and is not direction-corrected.",
            "Families with no test rows (see stated_by_ai_side.families_absent_from_test) have no estimate here.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check and measure the AI side's hand-off folder")
    ap.add_argument("--folder", required=True)
    ap.add_argument("--out", required=True, help="JSON file to write")
    ap.add_argument("--window", default="5min")
    ap.add_argument("--floor", type=float, default=0.05)
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    out = Path(a.out)
    try:
        if out.exists() and not a.force:
            raise pipeline.PipelineError(f"{out.name} already exists; use --force to overwrite")
        res = evaluate(a.folder, window=a.window, floor=a.floor, threshold=a.threshold)
    except (pipeline.PipelineError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    bad = [k for k, v in res["stated_numbers_match"].items() if not v]
    print(f"wrote {out.name}; stated numbers that do NOT match the files: {bad or 'none'}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())