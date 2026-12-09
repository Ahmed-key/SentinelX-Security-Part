# Demo script for the security part

Run everything from the repository root in PowerShell. Data in the demo is SYNTHETIC; say so at the start.
Prepare before the session: `.\.venv\Scripts\python -m pip install -r requirements-ui.txt` and
`.\.venv\Scripts\python -m sentinelx_grc.demo_inputs --out demo_inputs`.

## 1. The state of the repository (about 1 minute)
```
git log --oneline -5
.\.venv\Scripts\python -m pytest -q
.\.venv\Scripts\python -m sentinelx_grc.review --status
```
Show: all tests pass; the review state, who reviewed, what and against which sources. Say what is DECLARED
(impact values, likelihood bands) and that they are team decisions, not measurements.

## 2. From an incident to a governance record (about 2 minutes)
```
.\.venv\Scripts\python -m sentinelx_grc.report --demo --out demo_report.pdf
start demo_report.pdf
```
Walk the PDF: executive summary, risk matrix, triage queue, ATT&CK mapping, affected controls, "what flows cannot
tell you", evidence status. Point at the SYNTHETIC banner and at the evidence tags (RAN, SRC, RECALL, DECLARED).

## 3. The panel (about 2 minutes)
```
.\.venv\Scripts\python -m streamlit run sentinelx_grc\streamlit_demo.py
```
Show the counts by level, the masked IP column, the threshold slider, and the CSV and PDF downloads.
Say: the page listens on 127.0.0.1 only (`.streamlit/config.toml`).

## 4. The upload path under attack (about 3 minutes)
Switch off "Use SYNTHETIC demo data" and upload the files of `demo_inputs\` one by one:

| File | What the panel should do |
|---|---|
| 01_served_ok.csv | accepted; scored with the predicted family |
| 02_formula_injection.csv | accepted; download the CSV and show that the label starts with an apostrophe |
| 03_ground_truth_only.csv | refused in serving mode; explain why (ground truth would leak the answer); tick the evaluation box to show the warning |
| 04_probability_out_of_range.csv | rejected with the reason |
| 05_not_really_a_csv.csv | rejected: binary content |
| 06_wrong_type.exe | rejected: only .csv |

## 5. Why it can be trusted (about 1 minute)
```
.\.venv\Scripts\python -m sentinelx_grc.bench --out docs\grc\benchmark.json
.\.venv\Scripts\python -m sentinelx_grc.chapter --out docs\security_chapter.md --count-tests
```
Say: the speed figure is a timing on random data, measured on this machine, not a detection result. The chapter is
generated from the repository, so it cannot claim more than the files show.

## 6. On the AI side's real output (about 3 minutes)
This part uses the hand-off folder the AI side exported (`security_handoff_cic_ids2017`: test-split flows with
`score` and `proba_<family>`, the true labels in a separate file, and their stated numbers).
1. Check what they stated: `python -m sentinelx_grc.handoff_eval --folder <folder> --out handoff_check.json`. It
   re-computes accuracy, calibration error and the confusion counts from the files; the last line says whether any stated
   number does not match.
2. Build the incident table with the product path: `python -m sentinelx_grc.pipeline --flows <folder>\cic_ids2017_test_flows.csv --out incidents_cic.csv`.
3. Open the panel (`streamlit run sentinelx_grc/streamlit_demo.py`), switch to upload, load `incidents_cic.csv`. Show the review banner,
   the level counts, one incident in the detail tab, and the method tab.
4. Say it plainly: the flows are a weighted sample, so counts are not operational volumes, and `src_ip` is the raw
   Source IP. Quote only the numbers in section 5 of `docs/security_chapter.md`; they are read from `docs/grc/handoff_cic.json`.

## Questions to expect, and honest answers
- Is the mapping verified? ATT&CK IDs were checked against the official data by a script. NIST and ISO codes and names
  were compared with the published lists by an AI assistant and then by the security engineer (see `--status`). The
  licensed ISO text itself was not consulted.
- Are the impact values measured? No. They are declared per family by the team, with a written rationale.
- Does a high risk mean the technique was used? No. Flow records have no payload; the mapping says what a behaviour
  resembles.
- What was done with AI help? The code and documents were written with an AI assistant. The security engineer owns the
  part, ran everything, and recorded the review under his name in `_meta.curation`.
- What is not covered? The API and the model loading are on the AI side; rate limiting is not implemented here.