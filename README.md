# SentinelX: security part

This is the security and governance side of [SentinelX](https://github.com/D-engahmed/ml_project), our course
project on network intrusion triage. The model side decides which hosts and time windows look like an attack. This
repository takes that result and answers the questions a security team asks next: what kind of attack does this
resemble, how bad is it, which controls matter, and what should someone do first.

For every flagged window it gives you:

- the matching MITRE ATT&CK technique,
- the related NIST CSF 2.0 and ISO/IEC 27001:2022 controls,
- a risk score on a 5x5 grid (likelihood from the model probability, impact set per attack family),
- a short list of first actions,
- a PDF incident report and a CSV or JSON risk register.

It also says what it cannot know. Flow records have no payload, so a mapping describes what the behaviour looks like,
not proof that a technique was used. Every mapping entry carries a `flow_evidence_limit`, and every report states
how well each reference was checked.

## Install

```powershell
pip install "sentinelx-grc[ui] @ git+https://github.com/Ahmed-key/SentinelX-Security-Part.git"
```

Python 3.10 or newer (CI runs 3.11). The `ui` extra adds Streamlit; leave it out if you only need scoring and reports.

## Use it from the main project

The model side only has to hand over one table, one row per source IP and time window:

| column | meaning |
|---|---|
| `src_ip` | the address of the flow record |
| `window_start` | start of the window, ISO format (`2017-07-03 09:15:00`) |
| `n_flows` | flows in the window (optional) |
| `noisy_or` | probability that the window holds an attack, 0 to 1 |
| `predicted_family` | the family the model predicts (not the true label) |

```python
from sentinelx_grc.ui import render_grc_panel

render_grc_panel(incidents_df)      # inside the Streamlit page; with no argument it offers an upload box
```

```python
from sentinelx_grc import risk, report

scored = risk.score_incidents(incidents_df.rename(columns={"predicted_family": "family"}))
report.build_report(incidents_df.rename(columns={"predicted_family": "family"}), "report.pdf")
```

If you only have per-flow model output (`src_ip`, `timestamp`, `score` and one `proba_<Family>` column per class,
including the benign one), one command builds the windows and the predicted family:

```powershell
python -m sentinelx_grc.pipeline --flows flows.csv --out incidents.csv
python -m sentinelx_grc.pipeline --flows flows.csv --incidents their_incidents.csv --out merged.csv   # keep their table
```

Timestamps must already be repaired by the dataset loader. Raw dates like `03/07/2017 12:52:14` are refused on
purpose, because day-first and month-first cannot be told apart.

To check a hand-off folder from the model side (it recomputes the numbers they state and runs the whole path against
the true labels): `python -m sentinelx_grc.handoff_eval --folder <folder> --out result.json`.

## Try it

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m pytest -q
.\.venv\Scripts\python -m sentinelx_grc.report --demo --out demo.pdf     # synthetic data, checks the plumbing
.\.venv\Scripts\python -m streamlit run sentinelx_grc\streamlit_demo.py  # the panel, on 127.0.0.1 only
```

`demo.pdf` and the demo panel use made-up data. They show that the pieces work together; they are not results.

## How far you can trust it

Each claim in the documents carries one of four tags: **RAN** (we ran it and kept the output), **SRC** (read from a
named source), **RECALL** (from memory, not for the report until checked) or **DECLARED** (a decision of the team that
no source can verify).

- ATT&CK technique IDs and names are checked against the official STIX data (`scripts/verify_grc_ids.py`).
- NIST CSF and ISO 27001 codes and names were compared with published lists. The licensed ISO text itself was not used.
- Impact values and their reasons are DECLARED. They are not measured and not tied to asset value.
- Likelihood is a banding of a probability, so it is only as good as the model's calibration.

Who reviewed what, when, and against which source is stored in the mapping file and printed by
`python -m sentinelx_grc.review --status`. Until every review item is recorded, the report is marked DRAFT.

## Safety of the tools

Uploads are CSV only, with limits on size, rows, columns and cell length, and binary or archive content is refused.
Cells that could run as spreadsheet formulas are neutralised, IP addresses are masked by default, and no raw HTML is
sent to the browser. The panel listens on `127.0.0.1` only. The threat model is in `docs/threat_model.md`.

## What is where

```
sentinelx_grc/   the package: mapping (grc_mapping.json), risk scoring, report, panel, adapters, pipeline tool
configs/         a snapshot of the dataset profiles the mapping has to cover
scripts/         the ATT&CK ID check
tests/           unit tests, including hostile input and static checks
docs/            methodology, threat model, decisions, security chapter, demo script, evidence files
```

Defensive use only.