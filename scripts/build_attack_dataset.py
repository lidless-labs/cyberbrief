#!/usr/bin/env python3
"""Fetch and normalize the MITRE ATT&CK Enterprise STIX dataset."""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

SOURCE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
OUTPUT_PATH = Path(__file__).resolve().parents[1] / "backend/attack/enterprise_attack.json"
MIN_TECHNIQUES = 600
_SENTENCE_END_RE = re.compile(r"[.!?](?=\s|$)")
_ABBREVIATION_END_RE = re.compile(
    r"(?:\be\.g|\bi\.e|\betc|\bvs|\bcf|\bmr|\bmrs|\bms|\bdr|\bprof)\.$",
    re.IGNORECASE,
)


def _clean_description(description: str, limit: int = 400) -> str:
    """Normalize citations and links, then stop at a complete sentence or word."""
    first_paragraph = re.split(r"\r?\n\r?\n", description, maxsplit=1)[0]
    first_paragraph = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", first_paragraph)
    first_paragraph = re.sub(r"\(Citation:[^)]*\)", "", first_paragraph)
    text = re.sub(r"\s+", " ", first_paragraph).strip()
    if len(text) <= limit:
        return text

    prefix = text[:limit]
    sentence_ends = [
        match
        for match in _SENTENCE_END_RE.finditer(prefix)
        if not _ABBREVIATION_END_RE.search(prefix[: match.end()])
    ]
    if sentence_ends:
        return prefix[: sentence_ends[-1].end()].rstrip()

    word_end = prefix.rfind(" ")
    truncated = prefix[:word_end].rstrip() if word_end >= 0 else prefix
    abbreviation = _ABBREVIATION_END_RE.search(truncated)
    if abbreviation:
        start = abbreviation.start()
        if start > 0 and truncated[start - 1] == "(":
            start -= 1
        return truncated[:start].rstrip()
    return truncated


def build_dataset(objects: list[dict], *, min_techniques: int = MIN_TECHNIQUES) -> dict:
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
        if "enterprise-attack" not in item.get("x_mitre_domains", []):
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
                "description": _clean_description(item.get("description", "")),
                "url": url,
            }
        )
    techniques.sort(key=lambda entry: entry["techniqueId"])
    if len(techniques) < min_techniques:
        raise ValueError(
            f"Refusing to write only {len(techniques)} techniques; expected at least {min_techniques}"
        )
    return {"attackVersion": collection["x_mitre_version"], "techniques": techniques}


def _validate_size(dataset: dict, output_path: Path, min_techniques: int = MIN_TECHNIQUES) -> None:
    technique_count = len(dataset.get("techniques", []))
    if technique_count < min_techniques:
        raise ValueError(
            f"Refusing to write only {technique_count} techniques; expected at least {min_techniques}"
        )
    if output_path.exists():
        current = json.loads(output_path.read_text(encoding="utf-8"))
        current_count = (
            len(current.get("techniques", [])) if isinstance(current, dict) else len(current)
        )
        if current_count and technique_count < current_count * 0.8:
            raise ValueError(
                f"Refusing to replace {current_count} techniques with {technique_count}"
            )


def write_dataset_atomically(
    dataset: dict,
    output_path: Path = OUTPUT_PATH,
    *,
    min_techniques: int = MIN_TECHNIQUES,
) -> None:
    """Validate and atomically replace the generated JSON file."""
    _validate_size(dataset, output_path, min_techniques)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            json.dump(dataset, temp_file, ensure_ascii=False, indent=2)
            temp_file.write("\n")
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, output_path)
        directory_fd = os.open(output_path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()


def main() -> int:
    request = Request(SOURCE_URL, headers={"User-Agent": "CyberBRIEF-ATTACK-dataset-builder"})
    with urlopen(request, timeout=60) as response:
        source = json.load(response)

    dataset = build_dataset(source.get("objects", []))
    write_dataset_atomically(dataset)
    print(
        f"Wrote ATT&CK {dataset['attackVersion']} with "
        f"{len(dataset['techniques'])} techniques to {OUTPUT_PATH}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (http.client.IncompleteRead, OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(f"Failed to build ATT&CK dataset: {error}", file=sys.stderr)
        raise SystemExit(1)
