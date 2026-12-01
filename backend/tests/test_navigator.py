import json

from attack.navigator import generate_navigator_layer
from models import AttackTechnique, Report


def test_navigator_serializes_enterprise_layer_with_evidence(synthetic_report: Report) -> None:
    layer = generate_navigator_layer(synthetic_report.attack_mapping, synthetic_report.topic)
    document = json.loads(json.dumps(layer))

    assert document["name"] == "CyberBRIEF — Example incident review"
    assert document["description"] == "Auto-generated ATT&CK layer for: Example incident review"
    assert document["domain"] == "enterprise-attack"
    assert document["versions"]["layer"] == "4.5"
    assert {"Linux", "macOS", "Windows"} <= set(document["filters"]["platforms"])
    assert document["layout"]["showID"] is True
    assert document["layout"]["showName"] is True
    assert document["gradient"]["minValue"] == 0
    assert document["gradient"]["maxValue"] == 100
    assert document["techniques"] == [
        {
            "techniqueID": "T1059.001",
            "tactic": "execution",
            "color": "#fd8d3c",
            "comment": '"Example observation" — Record A\n"Second observation" — Record B',
            "enabled": True,
            "metadata": [],
            "links": [],
            "showSubtechniques": False,
            "score": 100,
        }
    ]


def test_navigator_uses_supplied_tactic_and_description_when_lookup_is_empty() -> None:
    technique = AttackTechnique(
        technique_id="T9999",
        name="Example technique",
        tactic=" Command & Control ",
        description="Description for an entry without evidence.",
    )

    layer = generate_navigator_layer([technique], "Fallback example")

    (entry,) = layer["techniques"]
    assert entry["techniqueID"] == "T9999"
    assert entry["tactic"] == "command-and-control"
    assert entry["color"] == "#d9d9d9"
    assert entry["comment"] == "Description for an entry without evidence."


def test_navigator_exports_empty_technique_list() -> None:
    layer = generate_navigator_layer([], "Empty report")

    assert layer["domain"] == "enterprise-attack"
    assert layer["techniques"] == []
