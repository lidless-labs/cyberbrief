import pytest

from export.markdown import export_markdown
from models import Report, TLPLevel


def test_markdown_starts_with_report_tlp(
    synthetic_report: Report, tlp_level: TLPLevel
) -> None:
    synthetic_report.tlp = tlp_level

    banner = export_markdown(synthetic_report).splitlines()[0]

    assert banner.startswith("> ")
    assert f"**{tlp_level.value}**" in banner


def test_markdown_report_structure_and_section_references(synthetic_report: Report) -> None:
    markdown = export_markdown(synthetic_report)

    assert "# Example incident review\n" in markdown
    assert "**Report ID:** `report-example-01`" in markdown
    assert "> The example records agree." in markdown
    assert "- **Name:** Example Group" in markdown
    assert "- [Observations](#observations)" in markdown
    assert '<a id="observations"></a>\n\n## Observations' in markdown
    assert (
        "First record reviewed. <sup>[1]</sup> Second record confirmed. <sup>[2]</sup>"
        in markdown
    )
    assert "## Summary\n\nNo additional observations.\n" in markdown


def test_markdown_serializes_ioc_and_technique_table_cells(synthetic_report: Report) -> None:
    synthetic_report.attack_mapping[0].description = "First | second\nthird"

    markdown = export_markdown(synthetic_report)

    assert r"| DOMAIN | `example.invalid` | Record A \| Record B |" in markdown
    assert "| IPV4 | `192.0.2.10` | — |" in markdown
    assert r"| T1059.001 | PowerShell | Execution | First \| second third |" in markdown
    assert "  - Both records describe the same event." in markdown


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="Markdown renders ConfidenceLevel.HIGH instead of its display value High.",
)
def test_markdown_uses_confidence_display_value(synthetic_report: Report) -> None:
    markdown = export_markdown(synthetic_report)

    assert "- **High** — The records agree" in markdown


def test_markdown_numbers_endnotes_in_source_order_and_sorts_bibliography(
    synthetic_report: Report,
) -> None:
    markdown = export_markdown(synthetic_report)
    endnotes, bibliography = markdown.split("## Endnotes\n\n", 1)[1].split(
        "## Bibliography\n\n", 1
    )

    assert (
        '1. "Zulu Record," Records, accessed June 2, 2026, https://records.example/zulu.'
        in endnotes
    )
    assert (
        '2. "Alpha Record," Records, accessed June 3, 2026, https://records.example/alpha.'
        in endnotes
    )
    assert endnotes.index("Zulu Record") < endnotes.index("Alpha Record")
    assert bibliography.index('"Alpha Record."') < bibliography.index('"Zulu Record."')


def test_markdown_omits_empty_optional_sections(synthetic_report: Report) -> None:
    synthetic_report.iocs = []
    synthetic_report.attack_mapping = []
    synthetic_report.confidence_assessments = []
    synthetic_report.sources = []
    synthetic_report.footnotes = []
    synthetic_report.bibliography = []

    markdown = export_markdown(synthetic_report)

    assert "Indicators of Compromise" not in markdown
    assert "MITRE ATT&CK Mapping" not in markdown
    assert "Confidence Assessments" not in markdown
    assert "## Endnotes\n\nNo sources to cite." in markdown
    assert "## Bibliography\n\nNo sources." in markdown
