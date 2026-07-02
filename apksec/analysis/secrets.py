from __future__ import annotations

import re

from apksec.analysis.base import Analyzer, iter_text_files
from apksec.models.enums import FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext
from apksec.rules.secret_patterns import SECRET_PATTERNS
from apksec.utils.fs import line_snippet, read_text_lossy
from apksec.utils.text import contains_sensitive_word, mask_secret, shannon_entropy


class SecretsAnalyzer(Analyzer):
    name = "secrets"
    description = "Detects hardcoded keys, tokens, credentials, private endpoints, and high-entropy secrets."

    def analyze(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for path in iter_text_files(context, max_size_bytes=1024 * 1024):
            try:
                text = read_text_lossy(path, max_bytes=1024 * 1024)
            except OSError:
                continue
            findings.extend(self._pattern_findings(path=str(path), text=text, seen=seen))
            findings.extend(self._entropy_findings(path=str(path), text=text, seen=seen))
            if len(findings) >= 300:
                findings.append(
                    self.finding(
                        title="Secret scan result limit reached",
                        category=FindingCategory.SECRETS,
                        severity=Severity.INFO,
                        description="The scanner reached the per-scan finding cap for secrets to keep reports usable.",
                        evidence="300 findings cap",
                        remediation="Triage existing findings first, then run targeted rules on the affected directories.",
                        confidence="high",
                        tags=["limit"],
                    )
                )
                return findings
        return findings

    def _pattern_findings(self, path: str, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        for secret_pattern in SECRET_PATTERNS:
            compiled = re.compile(secret_pattern.regex)
            for match in compiled.finditer(text):
                raw = self._best_match_value(match)
                if len(raw) < 6:
                    continue
                line_number = text.count("\n", 0, match.start()) + 1
                evidence = mask_secret(raw)
                fingerprint = f"{secret_pattern.name}|{path}|{line_number}|{evidence}"
                if fingerprint in seen:
                    continue
                seen.add(fingerprint)
                findings.append(
                    self.finding(
                        title=secret_pattern.name,
                        category=FindingCategory.SECRETS,
                        severity=secret_pattern.severity,
                        description=secret_pattern.description,
                        evidence=evidence,
                        file_path=path,
                        line_number=line_number,
                        code_snippet=self._masked_snippet(text, line_number, raw),
                        remediation=secret_pattern.remediation,
                        risk="Hardcoded credentials can be extracted from APKs and abused outside the app context.",
                        owasp_mapping=[
                            OWASPMobileTop10.IMPROPER_CREDENTIAL_USAGE,
                            OWASPMobileTop10.INADEQUATE_SUPPLY_CHAIN_SECURITY,
                        ],
                        confidence=secret_pattern.confidence.value,
                        tags=["secret", secret_pattern.name.lower().replace(" ", "-")],
                    )
                )
        return findings

    def _entropy_findings(self, path: str, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        assignment = re.compile(
            r"(?i)\b([A-Za-z0-9_.-]*(?:secret|token|password|apikey|api_key|key)[A-Za-z0-9_.-]*)\b\s*[:=]\s*['\"]([^'\"]{20,})['\"]"
        )
        for match in assignment.finditer(text):
            key, value = match.group(1), match.group(2)
            if not contains_sensitive_word(key):
                continue
            entropy = shannon_entropy(value)
            if entropy < 3.8:
                continue
            line_number = text.count("\n", 0, match.start()) + 1
            evidence = f"{key}={mask_secret(value)} entropy={entropy:.2f}"
            fingerprint = f"entropy|{path}|{line_number}|{evidence}"
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            findings.append(
                self.finding(
                    title="High-entropy sensitive value",
                    category=FindingCategory.SECRETS,
                    severity=Severity.MEDIUM,
                    description="A high-entropy value is assigned to a sensitive-looking variable or resource key.",
                    evidence=evidence,
                    file_path=path,
                    line_number=line_number,
                    code_snippet=self._masked_snippet(text, line_number, value),
                    risk="High-entropy values with secret-like names are often API tokens or cryptographic material.",
                    remediation="Confirm whether the value is sensitive, rotate it if production-scoped, and load it from a trusted backend or secure runtime configuration.",
                    owasp_mapping=[OWASPMobileTop10.IMPROPER_CREDENTIAL_USAGE],
                    confidence="medium",
                    tags=["entropy", "secret"],
                )
            )
        return findings

    @staticmethod
    def _best_match_value(match: re.Match[str]) -> str:
        groups = [group for group in match.groups() if group]
        if groups:
            return max(groups, key=len)
        return match.group(0)

    @staticmethod
    def _masked_snippet(text: str, line_number: int, raw_secret: str) -> str:
        snippet = line_snippet(text, line_number)
        if raw_secret:
            snippet = snippet.replace(raw_secret, mask_secret(raw_secret))
        return snippet

