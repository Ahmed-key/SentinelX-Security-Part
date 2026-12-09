"""Records the source comparison done on 2026-12-06 by the AI assistant. Safe to re-run.

This is NOT a human review: `python -m sentinelx_grc.review --status` still says pending afterwards.
The comparison was done by fetching the published documents (WebFetch, text extraction by a tool) and comparing
code and name strings by eye on the extracted tables; ATT&CK checks come from scripts/verify_grc_ids.py output.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinelx_grc import review

CHECKS = [
    {"item": "nist_csf",
     "result": "8 of 8 category codes and names match (DE.AE, DE.CM, ID.RA, PR.AA, PR.IR, PR.PS, RS.AN, RS.MA)",
     "source": "NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0, 2024-02-26, nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf"},
    {"item": "iso27001",
     "result": "13 of 13 control numbers and titles match (A.5.7 A.5.17 A.5.24 A.5.25 A.5.26 A.8.5 A.8.6 A.8.8 A.8.16 A.8.20 A.8.22 A.8.26 A.8.28)",
     "source": "two public lists (isms.online/iso-27001/annex-a, advisera.com/iso27001/annex-a-controls); the licensed ISO text was not consulted"},
    {"item": "control_names",
     "result": "21 of 21 names in controls_catalog.json match the sources above (letter case differs on some public lists)",
     "source": "NIST CSWP 29 and the two public ISO lists above"},
    {"item": "mitre",
     "result": "23 of 23 technique IDs and names match ATT&CK v20.1; tactic labels in the mapping are all within the official tactics of the mapped techniques",
     "source": "mitre-attack/attack-stix-data enterprise-attack.json via scripts/verify_grc_ids.py (docs/grc/verification_mitre.json)"},
]
OBSERVATIONS = [
    "Not verifiable from sources, so left DECLARED: impact values, rationale texts, likelihood bands and level cut-offs.",
    "Judgement, not fact: UNSW 'Analysis' covers more than active scanning; the single T1595 mapping is a simplification.",
    "Judgement: OtherAttack and Generic have impact 2 while Unknown_Anomaly has 3; reconnaissance families have no CIA letters.",
    "Mapping says what a behaviour resembles; flow records cannot show that a technique was actually used.",
]

if __name__ == "__main__":
    record = review.record_source_check("an AI assistant", CHECKS, OBSERVATIONS, date="2026-12-06")
    print("recorded source check:", record["by"], record["date"], f"({len(record['checks'])} checks)")
    print("human review state is unchanged; run: python -m sentinelx_grc.review --status")