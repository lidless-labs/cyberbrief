import pytest

from report.chicago_formatter import (
    format_bibliography_entry,
    format_footnote,
    format_short_note,
    format_sources_as_bibliography,
    format_sources_as_endnotes,
)


@pytest.fixture
def web_source() -> dict[str, str]:
    return {
        "title": "Example Record",
        "url": "https://www.records.example/example",
        "accessedAt": "2026-06-03T12:00:00Z",
    }


@pytest.mark.parametrize(
    ("author", "note", "entry"),
    [
        (
            "Avery Morgan Lee",
            '4. Avery Morgan Lee, "Example Record," Records, June 3, 2026,',
            'Lee, Avery Morgan. "Example Record." Records. June 3, 2026.',
        ),
        (
            "Lee",
            '4. Lee, "Example Record," Records, June 3, 2026,',
            'Lee. "Example Record." Records. June 3, 2026.',
        ),
        (
            None,
            '4. "Example Record," Records, accessed June 3, 2026,',
            '"Example Record." Records. Accessed June 3, 2026.',
        ),
    ],
)
def test_chicago_web_note_and_bibliography(
    web_source: dict[str, str], author: str | None, note: str, entry: str
) -> None:
    url = web_source["url"]

    assert format_footnote(web_source, 4, author=author) == f"{note} {url}."
    assert format_bibliography_entry(web_source, author=author) == f"{entry} {url}."


@pytest.mark.parametrize(
    ("source_type", "note", "entry"),
    [
        (
            "government",
            "3. Example Archive, *Example Record*, June 3, 2026,",
            "Example Archive. *Example Record*. June 3, 2026.",
        ),
        (
            "vendor",
            '3. Example Archive, "Example Record," June 3, 2026,',
            'Example Archive. "Example Record." June 3, 2026.',
        ),
    ],
)
def test_chicago_organization_note_and_bibliography(
    web_source: dict[str, str], source_type: str, note: str, entry: str
) -> None:
    options = {"author": "Example Archive", "source_type": source_type}
    url = web_source["url"]

    assert format_footnote(web_source, 3, **options) == f"{note} {url}."
    assert format_bibliography_entry(web_source, **options) == f"{entry} {url}."


def test_chicago_accepts_snake_case_date_and_keeps_unparsed_text(
    web_source: dict[str, str],
) -> None:
    del web_source["accessedAt"]
    web_source["accessed_at"] = "Spring 2026"

    assert format_footnote(web_source, 1) == (
        '1. "Example Record," Records, accessed Spring 2026, '
        "https://www.records.example/example."
    )


def test_chicago_short_notes_use_surname_and_abbreviate_long_title() -> None:
    assert format_short_note(
        {"title": "A Longer Example Record Title"}, 7, author="Avery Lee"
    ) == '7. Lee, "A Longer Example Record...."'
    assert format_short_note({"title": "Example Record"}, 8) == '8. "Example Record."'


def test_chicago_endnotes_follow_input_order_and_bibliography_sorts_case_insensitively(
    web_source: dict[str, str],
) -> None:
    sources = [
        {**web_source, "title": "Zulu Record"},
        {**web_source, "title": "alpha Record"},
    ]

    assert format_sources_as_endnotes(sources) == [
        '1. "Zulu Record," Records, accessed June 3, 2026, https://www.records.example/example.',
        '2. "alpha Record," Records, accessed June 3, 2026, https://www.records.example/example.',
    ]
    assert format_sources_as_bibliography(sources) == [
        '"alpha Record." Records. Accessed June 3, 2026. https://www.records.example/example.',
        '"Zulu Record." Records. Accessed June 3, 2026. https://www.records.example/example.',
    ]
