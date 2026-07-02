from apksec.ai.engine import LocalAIAnalysisEngine
from apksec.models.enums import FindingCategory, Severity
from apksec.models.finding import Finding
from apksec.models.scan import APKMetadata


def test_ai_engine_enriches_findings_and_summary():
    finding = Finding(
        analyzer="test",
        title="Hardcoded token",
        category=FindingCategory.SECRETS,
        severity=Severity.HIGH,
        description="A token exists.",
    )
    engine = LocalAIAnalysisEngine()
    enriched = engine.enrich_findings([finding])
    summary = engine.summarize(enriched, APKMetadata(package_name="com.example"))

    assert enriched[0].cvss_score > 0
    assert enriched[0].cvss_vector.startswith("CVSS:3.1/")
    assert summary.total_findings == 1
    assert summary.risk_score > 0
    assert summary.priority_recommendations

