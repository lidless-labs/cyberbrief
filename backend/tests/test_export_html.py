from export.html import export_html
from models import Report, TLPLevel


def test_html_marks_both_tlp_banners(synthetic_report: Report, tlp_level: TLPLevel) -> None:
    synthetic_report.tlp = tlp_level

    document = export_html(synthetic_report)
    banner = f'<div class="tlp-banner">{tlp_level.value}'

    assert document.count(banner) == 2
    assert document.index(banner) < document.index("<h1>")
    assert document.rindex(banner) > document.index("<h2>Bibliography</h2>")


def test_html_exports_report_tables_and_evidence(synthetic_report: Report) -> None:
    document = export_html(synthetic_report)

    assert document.startswith("<!DOCTYPE html>")
    assert document.endswith("</html>")
    assert "<h1>Example incident review</h1>" in document
    assert "<code>report-example-01</code>" in document
    assert "<p>The example records agree.</p>" in document
    assert '<span class="ta-value">Example Group</span>' in document
    assert 'id="observations"' in document
    assert '<span class="ioc-type">DOMAIN</span>' in document
    assert '<span class="ioc-value">example.invalid</span>' in document
    assert "<td>Record A | Record B</td>" in document
    assert 'href="https://attack.mitre.org/techniques/T1059/001"' in document
    assert '<span class="evidence-quote">&ldquo;Example observation&rdquo;</span>' in document
    assert '<span class="evidence-source">— Record A</span>' in document
    assert '<span class="conf-badge conf-high">High</span>' in document


def test_html_serializes_report_text_as_escaped_text(synthetic_report: Report) -> None:
    sample = """<example> A & B > "C" 'D'"""
    escaped = "&lt;example&gt; A &amp; B &gt; &quot;C&quot; &#x27;D&#x27;"
    synthetic_report.topic = sample
    synthetic_report.bluf = sample
    synthetic_report.sections[0].title = sample
    synthetic_report.sections[0].content = sample
    synthetic_report.sections[0].id = sample
    synthetic_report.iocs[0].value = sample
    synthetic_report.iocs[0].context = sample
    synthetic_report.attack_mapping[0].evidence[0].quote = sample

    document = export_html(synthetic_report)

    assert f"<h1>{escaped}</h1>" in document
    assert f"<p>{escaped}</p>" in document
    assert f"<h2>{escaped}</h2>" in document
    assert f'id="{escaped}"' in document
    assert f'<div class="section-content">{escaped}</div>' in document
    assert f'<span class="ioc-value">{escaped}</span>' in document
    assert f"<td>{escaped}</td>" in document
    assert f"&ldquo;{escaped}&rdquo;" in document
    assert "<example>" not in document


def test_html_links_inline_citations_to_preformatted_endnotes(synthetic_report: Report) -> None:
    synthetic_report.sections[0].content = "First record [1]. Second record [2]."

    document = export_html(synthetic_report)

    assert 'href="#endnote-1" title="See endnote 1">[1]</a>' in document
    assert 'href="#endnote-2" title="See endnote 2">[2]</a>' in document
    assert 'id="endnote-1">1. Example Archive, &quot;Zulu Record,&quot; June 2, 2026.' in document
    assert 'id="endnote-2">2. Example Archive, &quot;Alpha Record,&quot; June 3, 2026.' in document
    assert document.index("<h2>Endnotes</h2>") < document.index("<h2>Bibliography</h2>")
    entries = document.split("<h2>Bibliography</h2>", 1)[1]
    assert entries.index("Alpha Record") < entries.index("Zulu Record")


def test_html_formats_source_fallback_citations(synthetic_report: Report) -> None:
    synthetic_report.footnotes = []
    synthetic_report.bibliography = []

    document = export_html(synthetic_report)
    endnotes, bibliography = document.split("<h2>Endnotes</h2>", 1)[1].split(
        "<h2>Bibliography</h2>", 1
    )

    assert 'id="endnote-1">1. &quot;Zulu Record,&quot; Records, accessed June 2, 2026,' in endnotes
    assert 'id="endnote-2">2. &quot;Alpha Record,&quot; Records, accessed June 3, 2026,' in endnotes
    assert bibliography.index("Alpha Record") < bibliography.index("Zulu Record")


def test_html_omits_empty_optional_sections(synthetic_report: Report) -> None:
    synthetic_report.iocs = []
    synthetic_report.attack_mapping = []
    synthetic_report.confidence_assessments = []
    synthetic_report.sources = []
    synthetic_report.footnotes = []
    synthetic_report.bibliography = []

    document = export_html(synthetic_report)

    assert "<h2>Indicators of Compromise</h2>" not in document
    assert "<h2>MITRE ATT&CK Mapping</h2>" not in document
    assert "<h2>Confidence Assessments</h2>" not in document
    assert "<table>" not in document
    assert "No sources to cite." in document
    assert "No sources." in document
