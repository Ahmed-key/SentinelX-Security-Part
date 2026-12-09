"""Record, and list the checklist for, the human review of the mapping.

The mapping is drafted by an AI assistant from public knowledge. Until a person checks it, the report says so.
This module lets that person write down WHAT they checked, AGAINST WHAT, and WHEN. It cannot verify that the
check happened: it refuses to run without an explicit confirmation flag and without a named source, and it keeps
every earlier record in `review_history` so nothing is silently overwritten.

    python -m sentinelx_grc.review --checklist --out docs/review_checklist.md
    python -m sentinelx_grc.review --record --reviewer "Name" --source "NIST CSF 2.0 PDF, section ..." \
        --scope nist_csf,iso27001,control_names --i-checked-these-myself
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from . import risk
from .sanitize import safe_text

CATALOG_PATH = Path(__file__).resolve().parent / "controls_catalog.json"
SCOPE_HELP = {
    "nist_csf": "NIST CSF 2.0 category codes in every entry",
    "iso27001": "ISO/IEC 27001:2022 Annex A control numbers in every entry",
    "control_names": "control names in controls_catalog.json",
    "impact": "impact value 1-5 of every family",
    "rationale": "rationale and flow_evidence_limit text of every entry",
}


def _read(path: Path) -> dict:
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def _write(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(path)


def record_review(reviewer: str, source: str, scope: list[str], note: str = "", date: str | None = None,
                  mapping_path: str | Path | None = None, catalog_path: str | Path | None = None,
                  confirmed: bool = False) -> dict:
    """Write the review record into the mapping (and the catalog when control names were checked)."""
    if not confirmed:
        raise ValueError("refusing to record a review without explicit confirmation (--i-checked-these-myself)")
    reviewer = safe_text(reviewer, 80, escape=False)
    source = safe_text(source, 300, escape=False)
    note = safe_text(note, 400, escape=False)
    if len(reviewer) < 2:
        raise ValueError("reviewer name is required")
    if len(source) < 8:
        raise ValueError("source is required: say what you checked against (document, version, section)")
    bad = [x for x in scope if x not in risk.REVIEW_SCOPE]
    if bad or not scope:
        raise ValueError(f"scope must be a non-empty subset of {list(risk.REVIEW_SCOPE)}; got {scope}")
    date = date or dt.date.today().isoformat()
    dt.date.fromisoformat(date)  # raises ValueError on a malformed date

    mpath = Path(mapping_path or risk.MAPPING_PATH)
    raw = _read(mpath)
    curation = raw.setdefault("_meta", {}).setdefault("curation", {})
    history = list(curation.get("review_history", []))
    previous = curation.get("human_review")
    if isinstance(previous, dict):
        history.append(previous)
    # one source per scope item: a later partial review must not overwrite the source of an earlier item
    sources: dict[str, str] = {}
    if isinstance(previous, dict):
        old = previous.get("sources") or {item: previous.get("source", "") for item in previous.get("scope", [])}
        sources.update({k: v for k, v in old.items() if k in risk.REVIEW_SCOPE and v})
    sources.update({item: source for item in scope})
    union = sorted(sources, key=risk.REVIEW_SCOPE.index)
    record = {"reviewer": reviewer, "date": date,
              "source": " ; ".join(dict.fromkeys(sources[i] for i in union)),
              "sources": {i: sources[i] for i in union}, "scope": union}
    if note:
        record["note"] = note
    curation["human_review"] = record
    curation["review_history"] = history
    evidence = raw["_meta"].setdefault("evidence", {})
    for key in ("nist_csf", "iso27001"):
        if key in scope:
            evidence[key] = f"SRC: checked by {reviewer} on {date} against {source}"
    if "impact" in scope:
        evidence["impact"] = f"DECLARED and reviewed by {reviewer} on {date}"
    if set(union) >= set(risk.REVIEW_SCOPE) and str(raw["_meta"].get("version", "")).endswith("-draft"):
        raw["_meta"]["version"] = raw["_meta"]["version"][: -len("-draft")]
    _write(mpath, raw)

    if "control_names" in scope:
        cpath = Path(catalog_path or CATALOG_PATH)
        catalog = _read(cpath)
        meta = catalog.setdefault("_meta", {})
        meta["human_review"] = f"{reviewer}, {date}, against {source}"
        meta["evidence"] = f"SRC: control names checked by {reviewer} on {date} against {source}"
        _write(cpath, catalog)
    return record


def record_source_check(by: str, checks: list[dict], observations: list[str] | None = None, date: str | None = None,
                        mapping_path: str | Path | None = None, catalog_path: str | Path | None = None) -> dict:
    """Record a comparison against published sources done by a TOOL or ASSISTANT (not a person).

    This is NOT the human review: `review_status` stays unchanged. It stores what was compared, with which source and
    result, in `_meta.curation.source_check`, and moves the evidence tags of the checked frameworks from RECALL to a
    clearly worded SRC that says who checked and that no human has reviewed it. A later human review overwrites
    those tags with the reviewer's name.
    Each check: {"item": "nist_csf"|"iso27001"|"mitre"|..., "result": str, "source": str}.
    """
    by = safe_text(by, 80, escape=False)
    if len(by) < 2 or not checks:
        raise ValueError("need who did the check and at least one check")
    for c in checks:
        if not all(str(c.get(k, "")).strip() for k in ("item", "result", "source")):
            raise ValueError("every check needs item, result and source")
    date = date or dt.date.today().isoformat()
    dt.date.fromisoformat(date)
    mpath = Path(mapping_path or risk.MAPPING_PATH)
    raw = _read(mpath)
    curation = raw.setdefault("_meta", {}).setdefault("curation", {})
    record = {"by": by, "date": date, "checks": checks, "observations": observations or [],
              "note": "comparison against published sources by an assistant; not a human review"}
    curation["source_check"] = record
    evidence = raw["_meta"].setdefault("evidence", {})
    human = risk.review_status(raw["_meta"])
    for c in checks:
        item = c["item"]
        if item in ("nist_csf", "iso27001") and not (human["state"] != "pending" and item in human["scope"]):
            evidence[item] = f"SRC (checked by {by} on {date}, no human review yet): {c['result']} [{c['source']}]"
    _write(mpath, raw)
    if any(c["item"] == "control_names" for c in checks):
        cpath = Path(catalog_path or CATALOG_PATH)
        catalog = _read(cpath)
        meta = catalog.setdefault("_meta", {})
        names = next(c for c in checks if c["item"] == "control_names")
        meta["evidence"] = f"SRC (checked by {by} on {date}, no human review yet): {names['result']} [{names['source']}]"
        _write(cpath, catalog)
    return record


def checklist_markdown(mapping: dict | None = None, catalog: dict | None = None) -> str:
    """A printable checklist, one block per family, generated from the files so it cannot drift."""
    mapping = mapping or risk.load_mapping()
    catalog = catalog or _read(CATALOG_PATH)
    lines = ["# Human review checklist", "",
             "Generated by `python -m sentinelx_grc.review --checklist`. Tick a box only after YOU compared the item",
             "with the named document. Then record the review with `--record` (it asks for your name, the source",
             "and a confirmation flag). Nothing here is verified until you do that.", "",
             "Sources to compare against: NIST CSF 2.0 (nist.gov/cyberframework, free PDF); ISO/IEC 27001:2022",
             "Annex A (licensed text; compare numbers and titles with your university copy or a legitimate source).", "",
             "## Scope items", ""]
    for key in risk.REVIEW_SCOPE:
        lines.append(f"- `{key}`: {SCOPE_HELP[key]}")
    lines += ["", "## Control names (shared by all entries)", "", "| Done | Framework | Code | Name in the catalog |",
              "|---|---|---|---|"]
    for framework in ("nist_csf", "iso27001"):
        for code, name in sorted(catalog.get(framework, {}).items()):
            lines.append(f"| [ ] | {framework} | {code} | {name} |")
    lines += ["", "## Families", ""]
    for family in sorted(mapping):
        e = mapping[family]
        lines += [f"### {family}", "",
                  f"- [ ] impact {e['impact']} (CIA: {', '.join(e['cia'])}) - agree?",
                  f"- [ ] NIST CSF: {', '.join(e['nist_csf'])}",
                  f"- [ ] ISO 27001: {', '.join(e['iso27001'])}",
                  f"- [ ] rationale: {e['rationale']}",
                  f"- [ ] limit: {e['flow_evidence_limit']}", ""]
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--checklist", action="store_true", help="print or write the review checklist")
    ap.add_argument("--out", help="write the checklist to this file")
    ap.add_argument("--record", action="store_true", help="record a review you have done")
    ap.add_argument("--reviewer")
    ap.add_argument("--source", help="what you compared against (document, version, section)")
    ap.add_argument("--scope", help=f"comma separated: {','.join(risk.REVIEW_SCOPE)}")
    ap.add_argument("--note", default="")
    ap.add_argument("--date", help="YYYY-MM-DD (default: today)")
    ap.add_argument("--i-checked-these-myself", action="store_true", dest="confirmed")
    ap.add_argument("--status", action="store_true", help="print the current review state")
    args = ap.parse_args(argv)
    try:
        if args.status:
            print(json.dumps(risk.review_status(), indent=2))
        elif args.checklist:
            text = checklist_markdown()
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8", newline="\n")
                print(f"wrote {args.out}")
            else:
                print(text)
        elif args.record:
            scope = [x.strip() for x in (args.scope or "").split(",") if x.strip()]
            rec = record_review(args.reviewer or "", args.source or "", scope, args.note, args.date,
                                confirmed=args.confirmed)
            print(f"recorded: {json.dumps(rec)}")
            print(f"state: {risk.review_status()['state']}")
        else:
            ap.print_help()
        return 0
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())