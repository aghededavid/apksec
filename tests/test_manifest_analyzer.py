from pathlib import Path

from apksec.analysis.manifest import ManifestAnalyzer
from apksec.models.enums import Severity
from apksec.models.scan import APKMetadata, ComponentInfo, ScanContext


def test_manifest_analyzer_flags_debuggable_exported_and_backup(tmp_path: Path):
    metadata = APKMetadata(
        package_name="com.example",
        debuggable=True,
        allow_backup=True,
        permissions=["android.permission.READ_SMS"],
        components=[
            ComponentInfo(
                component_type="activity",
                name=".ExportedActivity",
                exported=True,
                permission=None,
                intent_filters=1,
                file_path=str(tmp_path / "AndroidManifest.xml"),
            )
        ],
    )
    context = ScanContext(
        scan_id="test",
        apk_path=tmp_path / "app.apk",
        workspace_root=tmp_path,
        extracted_dir=tmp_path / "extracted",
        apktool_dir=tmp_path,
        jadx_dir=tmp_path / "jadx",
        reports_dir=tmp_path / "reports",
        metadata=metadata,
        config=object(),
    )

    findings = ManifestAnalyzer().analyze(context)

    titles = {finding.title for finding in findings}
    assert "Application is debuggable" in titles
    assert "Application backup is enabled" in titles
    assert "Exported activity without permission" in titles
    assert any(finding.severity == Severity.HIGH for finding in findings)

