import pytest

from models import (
    IOC,
    AttackTechnique,
    ConfidenceAssessment,
    ConfidenceLevel,
    Evidence,
    IOCType,
    Report,
    ReportSection,
    ReportSource,
    ResearchTier,
    ThreatActorProfile,
    TLPLevel,
)


@pytest.fixture
def synthetic_report() -> Report:
    return Report(
        id="report-example-01",
        topic="Example incident review",
        created_at="2026-06-03T12:00:00Z",
        tier=ResearchTier.FREE,
        tlp=TLPLevel.GREEN,
        bluf="The example records agree.",
        threat_actor=ThreatActorProfile(
            name="Example Group",
            aliases=["Example Alias"],
            attribution="Training scenario",
        ),
        sections=[
            ReportSection(
                id="observations",
                title="Observations",
                content="First record reviewed. Second record confirmed.",
                citations=["[1]", "[2]"],
            ),
            ReportSection(
                id="summary",
                title="Summary",
                content="No additional observations.",
            ),
        ],
        iocs=[
            IOC(type=IOCType.DOMAIN, value="example.invalid", context="Record A | Record B"),
            IOC(type=IOCType.IPV4, value="192.0.2.10"),
        ],
        attack_mapping=[
            AttackTechnique(
                technique_id="T1059.001",
                name="PowerShell",
                tactic="Execution",
                description="Example technique description.",
                evidence=[
                    Evidence(quote="Example observation", source="Record A"),
                    Evidence(quote="Second observation", source="Record B"),
                ],
            ),
        ],
        sources=[
            ReportSource(
                title="Zulu Record",
                url="https://records.example/zulu",
                accessed_at="2026-06-02",
            ),
            ReportSource(
                title="Alpha Record",
                url="https://records.example/alpha",
                accessed_at="2026-06-03",
            ),
        ],
        footnotes=[
            '1. Example Archive, "Zulu Record," June 2, 2026.',
            '2. Example Archive, "Alpha Record," June 3, 2026.',
        ],
        bibliography=[
            'Example Archive. "Alpha Record." June 3, 2026.',
            'Example Archive. "Zulu Record." June 2, 2026.',
        ],
        confidence_assessments=[
            ConfidenceAssessment(
                finding="The records agree",
                confidence=ConfidenceLevel.HIGH,
                rationale="Both records describe the same event.",
            ),
        ],
    )


@pytest.fixture(params=list(TLPLevel), ids=lambda level: level.name)
def tlp_level(request: pytest.FixtureRequest) -> TLPLevel:
    return request.param
