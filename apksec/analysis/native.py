from __future__ import annotations

import re
from pathlib import Path

from apksec.analysis.base import Analyzer
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext


class NativeLibraryAnalyzer(Analyzer):
    name = "native"
    description = "Detects risky native library indicators such as unsafe functions, endpoints, and command execution."

    def analyze(self, context: ScanContext) -> list[Finding]:
        lib_dir = context.extracted_dir / "lib"
        if not lib_dir.exists():
            return []
        findings: list[Finding] = []
        for path in lib_dir.rglob("*.so"):
            findings.extend(self._scan_library(path))
        return findings[:100]

    def _scan_library(self, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = path.read_bytes()
        except OSError:
            return findings
        text = data[:5 * 1024 * 1024].decode("latin1", errors="ignore")
        checks = [
            (
                "Unsafe native string function referenced",
                r"\b(strcpy|strcat|sprintf|gets)\b",
                Severity.MEDIUM,
                "The native library references historically unsafe C string functions.",
                "Review native code and replace unsafe functions with bounded alternatives while enabling compiler hardening flags.",
                "memory-safety",
            ),
            (
                "Native command execution primitive referenced",
                r"\b(system|popen|execve)\b",
                Severity.MEDIUM,
                "The native library references command execution primitives.",
                "Ensure command execution is not reachable with attacker-controlled input and remove shell usage where possible.",
                "command-execution",
            ),
            (
                "HTTP endpoint embedded in native library",
                r"http://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+",
                Severity.MEDIUM,
                "A cleartext HTTP endpoint is embedded in native code.",
                "Migrate native endpoints to HTTPS and avoid embedding environment-specific endpoints in binary code.",
                "http",
            ),
        ]
        for title, pattern, severity, description, remediation, tag in checks:
            for match in re.compile(pattern).finditer(text):
                findings.append(
                    self.finding(
                        title=title,
                        category=FindingCategory.NATIVE,
                        severity=severity,
                        description=description,
                        evidence=match.group(0)[:300],
                        file_path=str(path),
                        risk="Native code issues can be harder to inspect and may expose memory safety or communication weaknesses.",
                        remediation=remediation,
                        owasp_mapping=[
                            OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS,
                            OWASPMobileTop10.INSECURE_COMMUNICATION,
                        ],
                        confidence=Confidence.LOW.value,
                        tags=["native", tag],
                    )
                )
                break
        if b"\x7fELF" in data[:4] and b"__stack_chk_fail" not in data:
            findings.append(
                self.finding(
                    title="Native library lacks stack canary indicator",
                    category=FindingCategory.NATIVE,
                    severity=Severity.LOW,
                    description="The ELF binary does not contain the usual stack protector failure symbol.",
                    evidence="__stack_chk_fail not found",
                    file_path=str(path),
                    risk="Missing compiler hardening can increase exploitability of native memory corruption bugs.",
                    remediation="Compile native code with stack protection and modern hardening flags such as PIE, RELRO, and fortify where supported.",
                    owasp_mapping=[OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS],
                    confidence=Confidence.LOW.value,
                    tags=["native", "hardening"],
                )
            )
        return findings

