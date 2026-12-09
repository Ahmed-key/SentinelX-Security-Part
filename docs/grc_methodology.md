# GRC methodology

Status: draft. Evidence tags follow the team protocol: **RAN** (executed, output kept), **SRC** (named source),
**RECALL** (from memory; not for the report until promoted), **DECLARED** (a team decision, not a measurement).

## 1. Purpose and scope
The security layer turns a detected incident into a governance record: which ATT&CK technique it resembles,
which NIST CSF 2.0 and ISO/IEC 27001:2022 controls are relevant, how risky it is on a 5x5 scale, and what an
analyst should do. It does not detect anything. It says what a detection means, and what flows cannot show.

## 2. Input
One row per host/time-window incident, taken from the team's incident table (`nids_core.incidents.build_windows`):

| Column | Meaning | Used as |
|---|---|---|
| `family` | attack family of the incident | key into `grc_mapping.json` (impact, references) |
| `noisy_or` | probability that the window holds at least one attack flow, from calibrated flow probabilities | likelihood |

Two cautions, both checked against the team's code:
1. `build_windows` fills `family` from **ground-truth** labels and leaves it empty for windows without a labelled
   attack. That is correct for evaluation. When serving, the **predicted** family must be passed in; a wrong
   family changes the impact, so family confusion has to be reported next to any risk figure.
2. `noisy_or` is the probability of *an attack*, not of the named family. Likelihood therefore reads
   "how sure are we that something malicious happened". Flow count is deliberately not an input, because
   noisy-OR already grows with it (documented in the team's `noisy_or` docstring).

## 3. Likelihood (1-5), a fixed banding of the probability
| Probability p | Likelihood |
|---|---|
| p >= 0.90 | 5 |
| p >= 0.70 | 4 |
| p >= 0.50 | 3 |
| p >= 0.20 | 2 |
| p < 0.20 | 1 |

The bands are DECLARED. The result is only as meaningful as the calibration behind `p`; the report must show
the calibration error (ECE) next to the risk register. On synthetic data the values are a plumbing check only.

## 4. Impact (1-5), declared per family
Impact reflects the worst plausible effect if the behaviour is what the family name says, using the CIA triad
(C confidentiality, I integrity, A availability). It is not tied to asset value, because flows carry none.
Where a flow cannot show success (for example an exploit attempt), impact assumes the attempt may have worked
but stops at 4; 5 is reserved for families the dataset describes as an actual compromise or leak.

| Family | Impact | CIA | ATT&CK | Tactic |
|---|---|---|---|---|
| PortScan | 2 | - | T1046, T1595 | Discovery / Reconnaissance |
| BruteForce | 3 | C | T1110.001 | Credential Access |
| DoS | 4 | A | T1499 | Impact |
| DDoS | 4 | A | T1498 | Impact |
| WebAttack | 4 | CI | T1190 | Initial Access |
| Botnet | 4 | CI | T1071 | Command and Control |
| Infiltration | 5 | CI | T1105, T1046 | Command and Control / Discovery |
| Heartbleed | 5 | C | T1190, T1212 | Initial Access / Credential Access |
| OtherAttack | 2 | - | none | Unclassified |
| Unknown_Anomaly | 3 | - | none | Unclassified |
| Reconnaissance | 2 | - | T1595, T1046 | Reconnaissance / Discovery |
| Analysis | 2 | - | T1595 | Reconnaissance |
| Fuzzers | 3 | - | T1595.002 | Reconnaissance |
| Exploits | 4 | CI | T1190, T1203, T1210 | Initial Access / Execution / Lateral Movement |
| Shellcode | 5 | CIA | T1190, T1203 | Initial Access / Execution |
| Worms | 5 | CIA | T1210 | Lateral Movement |
| Backdoor | 5 | CI | T1071, T1205 | Command and Control / Persistence |
| Generic | 2 | - | none | Unclassified |

## 5. Risk and levels
Risk = likelihood x impact (1..25). Levels: **Low 1-4, Medium 5-11, High 12-19, Critical 20-25**.
A register row per family reports the number of incidents, the mean and maximum probability, the maximum risk
score and the level of that maximum. `BENIGN` has no entry. A family without an entry falls back to
`OtherAttack` and is marked `mapped = false`, so a missing mapping is visible, never silent.

## 6. Reference frameworks
The qualitative likelihood x impact approach follows the ideas in NIST SP 800-30 Rev. 1 and ISO/IEC 27005
[RECALL: not re-read for this draft]. The control references use NIST CSF 2.0 categories and ISO/IEC 27001:2022
Annex A numbers.

## 7. Evidence status
| Item | Status | Where |
|---|---|---|
| ATT&CK technique IDs and names | **RAN** against the official ATT&CK STIX data (v20.1) | `scripts/verify_grc_ids.py`, `docs/grc/verification_mitre.json` |
| Which technique fits which family | DECLARED, from the dataset descriptions | `rationale` and `flow_evidence_limit` per entry |
| NIST CSF 2.0 category codes and names | **SRC**: 8 of 8 match NIST CSWP 29 (2024-02-26); checked by an assistant, then by the security engineer (see `_meta.curation`) | `grc_mapping.json`, `controls_catalog.json` |
| ISO 27001:2022 Annex A numbers and titles | **SRC** (secondary): 13 of 13 match two public lists; the licensed standard text was not consulted | `grc_mapping.json`, `controls_catalog.json` |
| Impact values | DECLARED | table in section 4 |
| Likelihood bands | DECLARED | section 3 |
Human review state is read from `_meta.curation.human_review` (`python -m sentinelx_grc.review --status`). Impact
values and rationales are declared judgements with no source to compare against; they count as reviewed only when the
security engineer records them. The report shows DRAFT until all items are recorded.

## 8. Limitations (state them in the report)
- Likelihood is a proxy for model confidence, not an exploitation probability, and depends on calibration.
- Impact is fixed per family and ignores asset value, exposure and existing controls.
- No threat intelligence feeds into the score.
- Flows have no payload. A mapping says what behaviour resembles, not that a technique was used. Three CIC web
  attacks are merged into one family and cannot be told apart; DoS versus DDoS and application versus network
  layer cannot be separated from flows.
- The testbed has few attacker IPs, so incident-level recall is optimistic (team decision D-001).
- Families with very few rows (Infiltration, Heartbleed) are indicative only.
- Defensive use only.

## 9. Changing the mapping
1. Edit `sentinelx_grc/grc_mapping.json` (every entry needs all required keys and a `flow_evidence_limit`).
2. If the team changed a dataset profile, copy it to `configs/profiles/`; the tests then demand an entry for
   every family in it.
3. Run `pytest`, `ruff check .` and `python scripts/verify_grc_ids.py`.
4. Record the decision in `docs/SECURITY_DECISIONS.md`.

## 10. When the family itself is uncertain
Impact depends on the family, so a confusion between a low-impact family (PortScan, 2) and a high-impact one
(Infiltration, 5) moves the risk a lot, and a single point estimate hides that. `risk.assess_with_family_uncertainty`
takes the model's probabilities over attack families and returns the point risk of the most probable family, the
probability-weighted expected risk, and a low-high risk range over every family with at least 5 % weight; it flags
ranges that cross a level boundary. The team model must supply per-family probabilities for this; until it does the
function is available but unused by the report.

## 11. Scale and reproducibility
`risk.score_incidents` is vectorised (numpy and pandas, no Python loop over rows). Its speed is measured by
`python -m sentinelx_grc.bench` on SYNTHETIC random data, on the machine that runs it; the last result is kept in
`docs/grc/benchmark.json` with the machine and library versions. It is a timing, not a detection result. The report
reads only the top rows it prints, so its cost is dominated by the scoring step. With a fixed `generated_at` the PDF is byte-for-byte reproducible.

## 12. Known limits seen on a real CIC-IDS2017 sample
RAN on 2026-12-07 against the file `CIC-IDS2017_Sample.parquet` (52,957 rows, 85 columns) that the team shared. How the
sample was drawn is not known, so these counts describe that file only, not the full dataset.
- **Source IP is not always the sender.** In 22,163 rows the `Source IP` differs from the first address in `Flow ID`
  (benign flows 69.8 percent, Bot 37.2 percent, every other attack label 0 percent). The register column `src_ip` is
  therefore "the address CICFlowMeter recorded as source", not a proven attacker. For Bot flows it can be the victim host.
- **One address stands for most attacks.** Every attack label except Bot and Infiltration comes from `172.16.0.1`, the
  address the attack machines share. A register grouped by source IP shows that one address for all of them.
- **Very small classes.** Heartbleed 11 rows, Web Attack SQL injection 21, Infiltration 36. Any per-family number for
  them is low-count and a detection is indicative only.
- **Raw timestamps are ambiguous.** The column mixes day-first slash dates and a 12-hour clock without AM/PM, and 46,957
  of the 52,957 values do not parse with a default reader. The tool `sentinelx_grc.pipeline` refuses slash dates instead of
  guessing; use the repaired timestamps from the dataset loader.
- **Column `Source_File` is not a feature.** In this sample it names the capture day, and each day holds specific attacks, so
  it would reveal the label. Drop it before any training or scoring.
