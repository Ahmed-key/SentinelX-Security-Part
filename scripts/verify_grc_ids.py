"""Check every ATT&CK ID and name in grc_mapping.json against the official STIX data.

Produces docs/grc/verification_mitre.json (RAN evidence). Needs internet (~40 MB, cached
in the temp folder). NIST CSF and ISO 27001 codes are NOT checked here (manual review).
"""
from __future__ import annotations

import datetime
import json
import sys
import tempfile
import urllib.request
from pathlib import Path

URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
       "enterprise-attack/enterprise-attack.json")
REPO = Path(__file__).resolve().parents[1]
MAPPING = REPO / "sentinelx_grc" / "grc_mapping.json"
OUT = REPO / "docs" / "grc" / "verification_mitre.json"
CACHE = Path(tempfile.gettempdir()) / "enterprise-attack.json"


def main() -> int:
    if not CACHE.exists():
        print("downloading ATT&CK STIX data ...")
        urllib.request.urlretrieve(URL, CACHE)
    bundle = json.loads(CACHE.read_text(encoding="utf-8"))
    version = None
    techniques = {}
    for obj in bundle["objects"]:
        if obj.get("type") == "x-mitre-collection":
            version = obj.get("x_mitre_version", version)
        if obj.get("type") != "attack-pattern":
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                techniques[ref["external_id"]] = obj

    mapping = {k: v for k, v in json.loads(MAPPING.read_text(encoding="utf-8")).items()
               if not k.startswith("_")}
    results, failures = [], 0
    for family, entry in mapping.items():
        for item in entry["mitre"]:
            obj = techniques.get(item["id"])
            if obj is None:
                status, official, tactics = "NOT_FOUND", None, []
            else:
                official = obj["name"]
                tactics = [p["phase_name"] for p in obj.get("kill_chain_phases", [])]
                if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                    status = "REVOKED_OR_DEPRECATED"
                elif official.strip().lower() != item["name"].strip().lower():
                    status = "NAME_MISMATCH"
                else:
                    status = "OK"
            failures += status != "OK"
            results.append({"family": family, "id": item["id"], "our_name": item["name"],
                            "official_name": official, "official_tactics": tactics,
                            "status": status})
            print(f"{status:22} {family:12} {item['id']:10} {item['name']!r} -> {official!r} {tactics}")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "checked_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "attack_version": version, "source": URL, "failures": failures, "results": results,
    }, indent=2), encoding="utf-8")
    print(f"\nATT&CK version {version}; failures: {failures}; wrote {OUT.relative_to(REPO)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())