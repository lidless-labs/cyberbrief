"""Coverage for the checked-in Enterprise ATT&CK dataset and Navigator layer."""

from attack.mapper import get_attack_version, lookup_technique, map_techniques_from_text
from attack.navigator import generate_navigator_layer


def test_lookup_finds_full_dataset_subtechnique() -> None:
    # T1021.002 was absent from the original hand-picked dataset.
    matches = lookup_technique("T1021.002")

    assert len(matches) == 1
    assert matches[0].technique_id == "T1021.002"
    assert lookup_technique("T1566.001")[0].technique_id == "T1566.001"


def test_partial_tcode_includes_subtechniques() -> None:
    matches = lookup_technique("T1059")
    technique_ids = {technique.technique_id for technique in matches}

    assert "T1059" in technique_ids
    assert "T1059.001" in technique_ids
    assert len(technique_ids) > 1


def test_name_matching_keeps_six_character_floor() -> None:
    matches = map_techniques_from_text("The attacker used PowerShell to execute commands.")
    technique_ids = {technique.technique_id for technique in matches}

    assert "T1059.001" in technique_ids
    assert "T1053.003" not in {
        technique.technique_id
        for technique in map_techniques_from_text("Cron was used by the attacker.")
    }


def test_navigator_layer_uses_dataset_attack_version() -> None:
    layer = generate_navigator_layer([], "version test")

    assert get_attack_version()
    assert layer["versions"]["attack"] == get_attack_version()
    assert layer["versions"]["navigator"] == "5.3.2"
