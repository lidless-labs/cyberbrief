"""Coverage for the checked-in Enterprise ATT&CK dataset and Navigator layer."""

import re

import attack.mapper as mapper
from attack.mapper import get_attack_version, lookup_technique, map_techniques_from_text
from attack.navigator import generate_navigator_layer


def test_lookup_finds_subtechnique_from_full_dataset() -> None:
    matches = lookup_technique("T1021.002")

    assert len(matches) == 1
    assert matches[0].technique_id == "T1021.002"
    assert lookup_technique("T1566.001")[0].technique_id == "T1566.001"


def test_tcode_query_does_not_search_descriptions() -> None:
    matches = lookup_technique("T1059")
    technique_ids = {technique.technique_id for technique in matches}

    assert "T1059" in technique_ids
    assert "T1059.001" in technique_ids
    assert all(re.fullmatch(r"T1059(?:\.\d{3})?", technique_id) for technique_id in technique_ids)


def test_partial_tcode_includes_subtechniques() -> None:
    matches = lookup_technique("T1059")
    technique_ids = {technique.technique_id for technique in matches}

    assert "T1059.001" in technique_ids
    assert "T1059.003" in technique_ids


def test_name_matching_uses_word_boundaries_and_avoids_bare_nouns() -> None:
    text = " ".join(
        [
            "The victim's server was rebooted after the incident.",
            "The malware was found on the host.",
            "The actor registered lookalike domains.",
            "Investigators reviewed the credentials stored on the appliance.",
            "The company provides cloud services and social media accounts.",
        ]
    )

    assert map_techniques_from_text(text) == []


def test_name_matching_pins_six_character_floor(monkeypatch) -> None:
    monkeypatch.setattr(
        mapper,
        "_TECHNIQUE_DB",
        [
            {"techniqueId": "T1111", "name": "A BC D", "tactic": "Execution"},
            {"techniqueId": "T2222", "name": "A B C", "tactic": "Execution"},
        ],
    )

    matches = map_techniques_from_text("A BC D A B C")

    assert [technique.technique_id for technique in matches] == ["T1111"]


def test_name_matching_skips_reconnaissance_and_resource_development() -> None:
    matches = map_techniques_from_text("Active Scanning and Acquire Infrastructure were observed.")

    assert "T1595" not in {technique.technique_id for technique in matches}
    assert "T1583" not in {technique.technique_id for technique in matches}


def test_navigator_layer_uses_dataset_attack_version() -> None:
    layer = generate_navigator_layer([], "version test")

    assert get_attack_version()
    assert layer["versions"]["attack"] == get_attack_version()
    assert layer["versions"]["navigator"] == "5.3.2"


def test_navigator_omits_missing_attack_version(monkeypatch) -> None:
    monkeypatch.setattr("attack.navigator.get_attack_version", lambda: None)

    layer = generate_navigator_layer([], "version test")

    assert "attack" not in layer["versions"]
