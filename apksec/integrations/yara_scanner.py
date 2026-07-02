from __future__ import annotations

from pathlib import Path

from apksec.analysis.base import Analyzer
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext
from apksec.utils.fs import iter_files


class YaraAnalyzer(Analyzer):
    name = "yara"
    description = "Runs optional YARA rules against extracted APK artifacts."

    def analyze(self, context: ScanContext) -> list[Finding]:
        if not context.config.enable_yara or not context.config.yara_rules_dir:
            return []
        try:
            import yara  # type: ignore
        except Exception:
            return []
        rules_dir = Path(context.config.yara_rules_dir)
        if not rules_dir.exists():
            return []
        rule_paths = list(rules_dir.rglob("*.yar")) + list(rules_dir.rglob("*.yara"))
        if not rule_paths:
            return []
        try:
            compiled = yara.compile(filepaths={path.stem: str(path) for path in rule_paths})
        except Exception as exc:
            return [
                self.finding(
                    title="YARA rules failed to compile",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.INFO,
                    description="Configured YARA rules could not be compiled.",
                    evidence=str(exc),
                    remediation="Fix or remove invalid YARA rules before re-running the scan.",
                    confidence=Confidence.HIGH.value,
                    tags=["yara", "configuration"],
                )
            ]

        findings: list[Finding] = []
        files = iter_files([context.extracted_dir, context.apktool_dir, context.jadx_dir], suffixes=None)
        for path in files[:20_000]:
            try:
                matches = compiled.match(str(path))
            except Exception:
                continue
            for match in matches:
                findings.append(
                    self.finding(
                        title=f"YARA rule matched: {match.rule}",
                        category=FindingCategory.CODE_SECURITY,
                        severity=Severity.MEDIUM,
                        description="A configured YARA rule matched an APK artifact.",
                        evidence=match.rule,
                        file_path=str(path),
                        risk="YARA matches require rule-specific review and may indicate suspicious or policy-violating content.",
                        remediation="Review the matching artifact and tune the YARA rule metadata to reflect confirmed business risk.",
                        owasp_mapping=[OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS],
                        confidence=Confidence.MEDIUM.value,
                        tags=["yara"],
                    )
                )
                if len(findings) >= 100:
                    return findings
        return findings

