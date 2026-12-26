#!/usr/bin/env python3
"""Rebuild metadata/attack-techniques.json from MITRE's published ATT&CK data.

Run by hand when MITRE releases a version, then run tools/guide_metadata.py to see
which cited techniques were revoked or renamed. Download the three bundles first:

  base=https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master
  for d in enterprise mobile ics; do curl -fsSLO "$base/$d-attack/$d-attack-20.2.json"; done
  python tools/update_attack_reference.py 20.2 {enterprise,mobile,ics}-attack-20.2.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

OUTPUT = Path(__file__).resolve().parents[1] / "metadata/attack-techniques.json"


def attack_id(item: dict) -> str | None:
    return next((r["external_id"] for r in item.get("external_references", [])
                 if r.get("source_name", "").startswith("mitre-") and re.fullmatch(r"T\d{4}(\.\d{3})?", r.get("external_id", ""))), None)


def collect(bundles: list[dict]) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for bundle in bundles:
        objects = {o["id"]: o for o in bundle["objects"]}
        moved = {o["source_ref"]: o["target_ref"] for o in bundle["objects"]
                 if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"}
        for item in objects.values():
            if item["type"] != "attack-pattern" or not (key := attack_id(item)):
                continue
            status = "revoked" if item.get("revoked") else "deprecated" if item.get("x_mitre_deprecated") else "active"
            if key in found and (found[key]["status"] == "active" or status != "active"):
                continue
            found[key] = {"name": item["name"], "status": status}
            target = objects.get(moved.get(item["id"], ""))
            if status == "revoked" and target and attack_id(target) not in (None, key):
                found[key]["replaced_by"] = attack_id(target)
    return dict(sorted(found.items()))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("version", help="ATT&CK version of the bundles, for example 20.2")
    parser.add_argument("bundles", type=Path, nargs="+", help="Downloaded STIX bundle files")
    args = parser.parse_args()
    bundles = [json.loads(path.read_text(encoding="utf-8")) for path in args.bundles]
    for path, bundle in zip(args.bundles, bundles):
        versions = {o.get("x_mitre_version") for o in bundle["objects"] if o["type"] == "x-mitre-collection"}
        if versions != {args.version}:
            print(f"{path}: contains version {versions}, not {args.version}")
            return 1
    techniques = collect(bundles)
    year = max(o["modified"][:4] for b in bundles for o in b["objects"] if o["type"] == "x-mitre-collection")
    head = {
        "version": args.version,
        "source": "https://github.com/mitre-attack/attack-stix-data",
        "license": "metadata/ATTACK-LICENSE.txt",
        "notice": f"© {year} The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
    }
    rows = ",\n".join(f"    {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in techniques.items())
    OUTPUT.write_text(json.dumps(head, ensure_ascii=False, indent=2)[:-2] + ',\n  "techniques": {\n' + rows + "\n  }\n}\n", encoding="utf-8")
    print(f"{len(techniques)} techniques, {sum(t['status'] == 'active' for t in techniques.values())} active, ATT&CK v{args.version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
