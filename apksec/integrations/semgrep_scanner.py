from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from apksec.analysis.base import Analyzer
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext


class SemgrepAnalyzer(Analyzer):
    name = "semgrep"
    description = "Runs optional Semgrep rules against decompiled Java and Kotlin sources."

    def analyze(self, context: ScanContext) -> list[Finding]:
        if not context.config.enable_semgrep or not context.config.semgrep_rules_dir:
            return []
        if shutil.which("semgrep") is None:
            return []
        rules_dir = Path(context.config.semgrep_rules_dir)
        if not rules_dir.exists():
            return []
        target = context.jadx_dir if context.jadx_dir.exists() else context.apktool_dir
        if not target.exists():
            return []
        command = [
            "semgrep",
            "--json",
            "--quiet",
            "--config",
            str(rules_dir),
            str(target),
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=min(300, context.config.analyzer_timeout_seconds),
                shell=False,
            )
        except Exception:
            return []
        if not completed.stdout:
            return []
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for result in payload.get("results", [])[:200]:
            extra = result.get("extra", {})
            path = result.get("path", "")
            start = result.get("start", {})
            message = extra.get("message", "Semgrep rule matched")
            severity = self._severity(extra.get("severity", "WARNING"))
            findings.append(
                self.finding(
                    title=f"Semgrep: {result.get('check_id', 'rule match')}",
                    category=FindingCategory.CODE_SECURITY,
                    severity=severity,
                    description=message,
                    evidence=extra.get("lines", "")[:500],
                    file_path=path,
                    line_number=start.get("line"),
                    code_snippet=extra.get("lines", "")[:500],
                    risk="Semgrep detected a source-level pattern that may represent insecure behavior.",
                    remediation=extra.get("metadata", {}).get(
                        "fix",
                        "Review the matched code and apply the remediation recommended by the rule owner.",
                    ),
                    owasp_mapping=[OWASPMobileTop10.INSUFFICIENT_INPUT_VALIDATION],
                    confidence=Confidence.MEDIUM.value,
                    tags=["semgrep", result.get("check_id", "")],
                )
            )
        return findings

    @staticmethod
    def _severity(value: str) -> Severity:
        normalized = value.upper()
        if normalized in {"ERROR", "CRITICAL"}:
            return Severity.HIGH
        if normalized == "WARNING":
            return Severity.MEDIUM
        return Severity.LOW

