#!/usr/bin/env python3
"""Fetch and normalize the MITRE ATT&CK Enterprise STIX dataset."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.request import Request, urlopen

SOURCE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
OUTPUT_PATH = Path(__file__).resolve().parents[1] / "backend/attack/enterprise_attack.json"
MIN_TECHNIQUES = 600


def build_dataset(objects: list[dict]) -> dict:
    collection = next(
        (
            item
            for item in objects
            if item.get("type") == "x-mitre-collection"
            and item.get("name") == "Enterprise ATT&CK"
        ),
        None,
    )
    if not collection or not collection.get("x_mitre_version"):
        raise ValueError("Enterprise ATT&CK collection version is missing")

    tactic_names = {
        item["x_mitre_shortname"]: item["name"]
        for item in objects
        if item.get("type") == "x-mitre-tactic" and item.get("x_mitre_shortname")
    }
    techniques = []
    for item in objects:
        if item.get("type") != "attack-pattern":
            continue
        if item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        if "enterprise-attack" not in item.get(" ಸಂಪ", item.get("x_mitre_domains", [])):
            continue
        external_id = next(
            (
                ref.get("external_id")
                for ref in item.get("external_references", [])
                if ref.get("source_name") == "mitre-attack"
                and ref.get("external_id", "").startswith("T")
            ),
            None,
        )
        if not external_id:
            continue
        phases = [
            tactic_names[phase["phase_name"]]
            for phase in item.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
            and phase.get("phase_name") in tactic_names
        ]
        description = item.get("description", "").split("\n\n", 1)[0][:400]
        url = next(
            (
                ref.get("url")
                for ref in item.get("external_references", [])
                if ref.get("source_name") == "mitre-attack"
                and ref.get("external_id") == external_id
            ),
            "",
        )
        techniques.append(
            {
                "techniqueId": external_id,
                "name": item.get("name", ""),
                "tactic": phases[0] if phases else "",
                "tactics": phases,
                "description": description,
                "url": url,
            }
        )
    techniques.sort(key=lambda entry: entry["techniqueId"])
    if len(techniques) < MIN_TECHNIQUES:
        raise ValueError(
            f"Refusing to write only {len(techniques)} techniques; expected at least {MIN_TECHNIQUES}"
        )
    return {"attackVersion": collection["x_mitre_version"], "techniques": techniques}


def main() -> int:
    request = Request(SOURCE_URL, headers={"User-Agent": "CyberBRIEF-ATTACK-dataset-builder"})
    with urlopen(request, timeout=60) as response:
        source = json.load(response)

    dataset = build_dataset(source.get("objects", []))
    if OUTPUT_PATH.exists():
        current = json.loads(OUTPUT_PATH.read_text(encoding="utf-8"))
        current_count = len(current.get("techniques", [])) if isinstance(current, dict) else len(current)
        if current_count and len(dataset["techniques"]) < current_count * 0.8:
            raise ValueError(
                f"Refusing to replace {current_count} techniques with {len(dataset['techniques'])}"
            )
    OUTPUT_PATH.write_text(
        json.dumps(dataset, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"Wrote ATT&CK {dataset['attackVersion']} with "
        f"{len(dataset['techniques'])} techniques to {OUTPUT_PATH}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(f"Failed to build ATT&CK dataset: {error}", file=sys.stderr)
        raise SystemExit(1)
