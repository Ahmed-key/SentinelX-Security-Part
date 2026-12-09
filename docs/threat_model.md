# Threat model of the system itself

Status: draft, written before the application exists. Every row is a design requirement or a risk, not a
finding. Evidence tag for all rows: **DESIGN** until a test or run turns it into **RAN**.
Scope follows the team plan (`docs/team/PLAN.md`, phase P4): a FastAPI service (`/score`, `/incidents`), a
Streamlit app that accepts a CSV upload, a PDF report, trained model files, and deployment to a public host.

## 1. Assets and trust boundaries
```
 user CSV upload --(1)--> Streamlit / FastAPI --(2)--> model files (joblib / torch)
                                  |                         ^ loaded from the repository only
                                  +--(3)--> incidents + GRC cards --(4)--> PDF / CSV export
 (1) untrusted input   (2) code-execution boundary   (3) uploaded values flow into text   (4) leaves the system
```
Assets: model files (integrity), uploaded flow data (contains IP addresses), reports (must not carry injected
content), the hosting account and its tokens, and the credibility of the results.

## 2. Threats (STRIDE-oriented)
| # | Threat | Scenario | Mitigation | Verification to write |
|---|---|---|---|---|
| T1 | Tampering / injection: CSV formula injection | a cell such as `=cmd...` in a label or IP column is copied into an exported CSV or table and executed by a spreadsheet | prefix or reject cells that start with `=`, `+`, `-`, `@`, tab or CR in every export; never write raw upload strings | `sentinelx_grc/export.py` neutralises every text cell of the risk register (`sanitize_dataframe`); `tests/test_export.py` and `tests/test_ui.py` use hostile labels (RAN). **Scope**: exports produced by this package only. Any other export path in the team's app is outside this repo and needs its own test (gate P4) |
| T2 | Tampering: text injection into the PDF | upload-derived strings put into the report break layout or smuggle content | escape and length-limit every uploaded string before it enters the report; render plain text only | `safe_text` is applied to every uploaded value in `sentinelx_grc/report.py`; `tests/test_report.py` builds a PDF from hostile strings (RAN: markup shown literally, unknown family flagged, non-Latin text does not crash) |
| T3 | Denial of service: oversized or decompression-bomb upload | a very large file or an extreme row/column count exhausts memory | maximum upload size, row and column limits, chunked reading, timeout | `sentinelx_grc/limits.py`: CSV only, size, row, column and cell-length caps, binary and archive refusal, header/row shape check; `tests/test_limits.py` (RAN). `.streamlit/config.toml` caps uploads at 25 MB (`tests/test_hardening.py`, RAN). The report CLI also refuses an input above 50 MB. A timeout and a rate limit are not implemented |
| T4 | Tampering: malformed schema | missing columns, wrong dtypes, infinities, extra columns | strict schema validation against the feature list before scoring; reject, never guess | `sentinelx_grc/adapter.py` (`contract_problems`, `prepare`) rejects missing columns, probabilities outside [0, 1], infinities and non-numeric values; serving mode refuses the ground-truth `family` column; `tests/test_adapter.py`, `tests/test_limits.py` (RAN). Scope: the incident table; the model's own feature schema is the AI side's |
| T5 | Elevation of privilege: insecure deserialization | a pickled or joblib model file from an untrusted source runs code on load | load model files from the repository or a pinned release only; never accept an uploaded model; verify a hash | `tests/test_static_hardening.py` (RAN) fails if the package imports pickle, joblib or marshal, calls `eval`, `exec` or `yaml.load`, or reads model files. Scope: this package only; the AI side's model loading is outside this repo |
| T6 | Information disclosure: uploaded IP addresses | flows hold source and destination IPs | do not store uploads; do not log raw rows; keep IPs out of features (team rule) and out of public samples; add a disclaimer | the report and the register mask IPs by default (`mask_ip`; `tests/test_sanitize.py` and `tests/test_export.py`, RAN: 192.168.10.5 becomes 192.168.10.x); the UI keeps an upload in memory for the request only and does not store it (`tests/test_ui.py`). Logging and temp files of the team's app are outside this repo and still open |
| T7 | Information disclosure: secrets | hosting token or API key committed or printed | secrets only in the host's secret store; `.env` ignored; scan history before going public | `tests/test_static_hardening.py` scans every tracked text file for common key and private-key patterns (RAN); `.env` is git-ignored. A history scan with a dedicated tool is not run |
| T8 | Tampering: dependency and supply chain | an outdated or malicious package, or a mutable CI action | pinned versions, `pip-audit`, pinned action versions, least-privilege CI token | `pip-audit -r requirements.txt` output is kept in `docs/grc/pip_audit.txt` (first line: when and by what it was run). Open: CI actions use version tags, not commit hashes, and there is no lock file |
| T9 | Tampering: model poisoning by retraining | uploaded data is fed back into training | never retrain automatically on uploads; the retraining study uses curated data only | design review |
| T10 | Spoofing / evasion: adversarial traffic | an attacker shapes flows to look benign; a detector may also learn the attacker host rather than the behaviour (few attacker IPs in the testbed) | documented limitation; unsupervised detectors as a second view; port and window-feature ablation (team plan) | report section on limits |
| T11 | Repudiation / trust: misleading explanation | an explanation shown as truth when two methods disagree | show the team's `consistent / disputed` flag; never present one attribution as fact | check the flag is rendered |
| T12 | Denial of service / abuse of the API | repeated heavy `/score` calls | request size limit, rate limit, timeout; authentication if the service is exposed beyond a demo | load test with a small burst |
| T13 | Tampering: unsafe HTML in the UI | uploaded strings rendered with `unsafe_allow_html` | render uploaded values as plain text only | `tests/test_static_hardening.py` fails if the package uses `unsafe_allow_html` (RAN); uploaded values are shown with `st.dataframe` and `st.metric` only (`tests/test_ui.py`) |

## 3. Out of scope
Physical security, the host provider's own security, and an attacker who already controls the repository.

## 4. Responsible use
The system is for defensive evaluation of network flow data. It makes no claim of zero-day detection
(leave-one-family-out is a proxy, team protocol 8.3) and no claim of production-grade protection.

## 5. Status
Evidence in this repository (RAN = a test in `tests/`): T1, T2, T3, T4, T5, T6, T7 and T13 have tests, each with the
scope written in its row. Not covered here: T8 (supply chain: `pip-audit` has not been recorded unless
`docs/grc/pip_audit.txt` exists), T9 (design rule), T10 and T11 (limitations and the explanation flag belong to the AI
side), T12 (the API is not in this repository). Rows are requirements or risks until the tests named in them pass; the
test suite is the source of truth, not this table.