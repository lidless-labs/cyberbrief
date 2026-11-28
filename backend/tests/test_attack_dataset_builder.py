"""Tests for normalizing and safely writing the ATT&CK source bundle."""

import json

import pytest

from scripts.build_attack_dataset import (
    _clean_description,
    build_dataset,
    write_dataset_atomically,
)


@pytest.fixture
def stix_objects() -> list[dict]:
    return [
        {
            "type": "x-mitre-collection",
            "name": "Enterprise ATT&CK",
            "x_mitre_version": "20.1",
        },
        {
            "type": "x-mitre-tactic",
            "x_mitre_shortname": "execution",
            "name": "Execution",
        },
        {
            "type": "attack-pattern",
            "name": "Valid Technique",
            "x_mitre_domains": ["enterprise-attack"],
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
            ],
            "description": "Uses a [linked label](https://example.test/path) to act. "
            "(Citation: Example Source)",
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": "T1000",
                    "url": "https://attack.mitre.org/techniques/T1000",
                }
            ],
        },
        {
            "type": "attack-pattern",
            "name": "Revoked Technique",
            "revoked": True,
            "x_mitre_domains": ["enterprise-attack"],
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1001"}],
        },
        {
            "type": "attack-pattern",
            "name": "Deprecated Technique",
            "x_mitre_deprecated": True,
            "x_mitre_domains": ["enterprise-attack"],
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1002"}],
        },
    ]


@pytest.fixture
def abbreviation_stix_objects(stix_objects) -> list[dict]:
    objects = list(stix_objects[:2])
    for technique_id, name, abbreviation in (
        ("T1056", "Input Capture", "e.g."),
        ("T1105", "Ingress Tool Transfer", "i.e."),
    ):
        objects.append(
            {
                "type": "attack-pattern",
                "name": name,
                "x_mitre_domains": ["enterprise-attack"],
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
                ],
                "description": f"{technique_id} description. "
                + ("A detailed explanation of the technique and its implementation. " * 5)
                + f"( {abbreviation} an illustrative example that continues beyond the cap.",
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": technique_id}
                ],
            }
        )
    return objects


def test_build_dataset_filters_revoked_and_deprecated_and_extracts_version(stix_objects) -> None:
    dataset = build_dataset(stix_objects, min_techniques=1)

    assert dataset["attackVersion"] == "20.1"
    assert [entry["techniqueId"] for entry in dataset["techniques"]] == ["T1000"]
    assert dataset["techniques"][0]["tactic"] == "Execution"
    assert dataset["techniques"][0]["tactics"] == ["Execution"]


def test_build_dataset_strips_links_and_citation(stix_objects) -> None:
    dataset = build_dataset(stix_objects, min_techniques=1)
    description = dataset["techniques"][0]["description"]

    assert description == "Uses a linked label to act."
    assert "https://example.test" not in description
    assert "Citation:" not in description


def test_description_cap_ends_at_word_boundary() -> None:
    description = _clean_description("word " * 100)

    assert len(description) < 400
    assert not description.endswith(" ")
    assert description.split()[-1] == "word"


def test_build_dataset_does_not_end_description_in_common_abbreviation(
    abbreviation_stix_objects,
) -> None:
    dataset = build_dataset(abbreviation_stix_objects, min_techniques=2)

    assert [entry["techniqueId"] for entry in dataset["techniques"]] == ["T1056", "T1105"]
    for entry in dataset["techniques"]:
        description = entry["description"]
        assert len(description) <= 400
        assert not description.endswith(("e.g.", "i.e.", "( e.g.", "( i.e."))


def test_build_dataset_refuses_small_result(stix_objects) -> None:
    with pytest.raises(ValueError, match="expected at least 2"):
        build_dataset(stix_objects, min_techniques=2)


def test_atomic_writer_refuses_material_shrink(tmp_path) -> None:
    output_path = tmp_path / "dataset.json"
    original = {"attackVersion": "old", "techniques": [{"techniqueId": f"T{i}"} for i in range(10)]}
    output_path.write_text(json.dumps(original), encoding="utf-8")
    replacement = {"attackVersion": "new", "techniques": [{"techniqueId": f"T{i}"} for i in range(7)]}

    with pytest.raises(ValueError, match="Refusing to replace 10 techniques with 7"):
        write_dataset_atomically(replacement, output_path, min_techniques=0)

    assert json.loads(output_path.read_text(encoding="utf-8")) == original
    assert list(tmp_path.iterdir()) == [output_path]
