from __future__ import annotations

import re
from abc import ABC, abstractmethod
from pathlib import Path

from apksec.models.enums import FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext
from apksec.rules.security_rules import CATEGORY_OWASP_MAP, DEFAULT_REMEDIATION
from apksec.utils.fs import TEXT_SUFFIXES, iter_files, line_snippet, read_text_lossy


class Analyzer(ABC):
    name: str = "base"
    description: str = ""

    @abstractmethod
    def analyze(self, context: ScanContext) -> list[Finding]:
        raise NotImplementedError

    def finding(
        self,
        *,
        title: str,
        category: FindingCategory,
        severity: Severity,
        description: str,
        evidence: str = "",
        file_path: str = "",
        line_number: int | None = None,
        code_snippet: str = "",
        remediation: str = "",
        risk: str = "",
        owasp_mapping: list[OWASPMobileTop10] | None = None,
        confidence: str = "medium",
        tags: list[str] | None = None,
    ) -> Finding:
        mapped = owasp_mapping or CATEGORY_OWASP_MAP.get(category.value, [])
        return Finding(
            analyzer=self.name,
            title=title,
            category=category,
            severity=severity,
            evidence=evidence,
            file_path=file_path,
            line_number=line_number,
            code_snippet=code_snippet,
            description=description,
            risk=risk,
            remediation=remediation or DEFAULT_REMEDIATION.get(category.value, ""),
            owasp_mapping=mapped,
            confidence=confidence,  # type: ignore[arg-type]
            tags=tags or [],
        )


def text_roots(context: ScanContext) -> list[Path]:
    return [context.jadx_dir, context.apktool_dir, context.extracted_dir]


def iter_text_files(context: ScanContext, max_size_bytes: int = 2 * 1024 * 1024) -> list[Path]:
    return iter_files(text_roots(context), TEXT_SUFFIXES, max_size_bytes=max_size_bytes)


def regex_findings_in_files(
    *,
    analyzer: Analyzer,
    context: ScanContext,
    pattern: str,
    title: str,
    category: FindingCategory,
    severity: Severity,
    description: str,
    remediation: str,
    risk: str = "",
    flags: int = re.IGNORECASE,
    max_findings: int = 50,
    tags: list[str] | None = None,
) -> list[Finding]:
    compiled = re.compile(pattern, flags)
    findings: list[Finding] = []
    seen: set[str] = set()
    for path in iter_text_files(context):
        try:
            text = read_text_lossy(path)
        except OSError:
            continue
        for match in compiled.finditer(text):
            line_number = text.count("\n", 0, match.start()) + 1
            evidence = match.group(0)[:300]
            fingerprint = f"{title}|{path}|{line_number}|{evidence}"
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            findings.append(
                analyzer.finding(
                    title=title,
                    category=category,
                    severity=severity,
                    description=description,
                    remediation=remediation,
                    risk=risk,
                    evidence=evidence,
                    file_path=str(path),
                    line_number=line_number,
                    code_snippet=line_snippet(text, line_number),
                    tags=tags,
                )
            )
            if len(findings) >= max_findings:
                return findings
    return findings

