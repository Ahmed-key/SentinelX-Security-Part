# Security-layer decisions

## S-001 Separate repository, declared impact, probability-banded likelihood (2026-12-05)
Context: the team repository (D-engahmed/ml_project) owns data, models and incident aggregation. Its
HANDOFF_001 plans `nids_core/grc.py` and `grc/mapping.yaml`, not pushed when this was written. This repository
holds an independent security layer: one mapping file, a risk module and the tests and checks around them.
One canonical GRC module must be chosen before the final merge.
Decision: `sentinelx_grc/grc_mapping.json` maps each dataset family of both profiles (CIC-IDS2017 and
UNSW-NB15) plus OtherAttack and Unknown_Anomaly to ATT&CK, NIST CSF 2.0 and ISO 27001:2022 references.
Impact (1-5) is DECLARED per family. Likelihood (1-5) is a fixed banding of the incident noisy-OR probability
and means "something malicious happened", not "this family". Risk = likelihood x impact; Low 1-4, Medium 5-11,
High 12-19, Critical 20-25. Flow count is not an input. Every entry states `flow_evidence_limit`.
Evidence: ATT&CK IDs and names are checked against the official STIX data by `scripts/verify_grc_ids.py`
(RAN; result in `docs/grc/verification_mitre.json`). NIST CSF and ISO 27001 codes were RECALL when drafted. On 2026-12-06 an assistant compared them with the official
NIST CSWP 29 (8 of 8 match) and two public ISO lists (13 of 13 match) and recorded it as `curation.source_check`; the
security engineer then recorded his own review in `curation.human_review` (reviewer, date, sources, scope). The
current state is whatever `python -m sentinelx_grc.review --status` prints; the report follows it. The licensed ISO
text was not consulted. Impact values and rationales cannot be checked against a source; they stay DECLARED.
Open risks: the team's `build_windows` fills `family` from ground truth, so serving must pass the predicted
family; Analysis, Fuzzers and Generic are coarse fits; synthetic-data runs prove plumbing only.

## S-002 Sanitisation helpers live in this repository and are called by whichever report builder exists (2026-12-05)
Context: the AI side plans its own `report.py` and a Streamlit upload (HANDOFF_001 section 3), so a second report
builder here would duplicate work. The team plan makes upload limits and CSV-injection tests a gate (P4).
Decision: `sentinelx_grc/sanitize.py` provides pure functions: `neutralize_cell` and `sanitize_dataframe` for
spreadsheet exports (a text cell starting with `=`, `+`, `-`, `@`, also after leading whitespace, or with tab or
carriage return gets a leading quote; real numbers are untouched) and `safe_text` for PDF paragraphs and UI labels
(control characters removed, whitespace collapsed, length limited, `& < >` escaped). Any exporter or report
builder must call them on every value that came from an upload.
Evidence: unit tests (RAN). Not evidence: that any exporter calls them. Full-width look-alike characters are not
treated as formula starts (a spreadsheet does not run them); this is RECALL and worth one manual check.

## S-003 This repository holds a full, tested reference implementation of the security side (2026-12-06)
Context: HANDOFF_001 plans `grc.py`, `grc/mapping.yaml` and `report.py` on the AI side, not pushed when this was
written. The security engineer owns this part and asked for a complete implementation here, to be the reference.
Decision: this repository provides (1) the mapping and the engine (`risk.py`: single card, vectorised incident
scoring, risk range under family uncertainty), (2) the sanitising helpers, (3) the PDF report
(`report.py`, stream or path output, IP masking, reproducible), (4) a catalog of control names. The team's
modules, once pushed, are reviewed against these; one canonical set must be chosen before the final merge.
Evidence: 143 unit tests (RAN). The report was rendered and inspected page by page on synthetic data. Not
evidence: any run on real data, any use by the team's pipeline, calibration of the probabilities.
Open risks: impact values and rationales are declared judgements; the report cannot show the model's explanations unless the model side
supplies them; the family passed in must be the predicted one.