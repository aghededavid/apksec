from __future__ import annotations

import re
from pathlib import Path

from apksec.analysis.base import Analyzer, iter_text_files
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext
from apksec.utils.fs import line_snippet, read_text_lossy
from apksec.utils.text import contains_sensitive_word


class CodeSecurityAnalyzer(Analyzer):
    name = "code_security"
    description = "Detects debug code, sensitive logging, WebView risks, weak device checks, and obfuscation gaps."

    def analyze(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        source_files = iter_text_files(context)
        for path in source_files:
            try:
                text = read_text_lossy(path)
            except OSError:
                continue
            findings.extend(self._logging_findings(path, text, seen))
            findings.extend(self._webview_findings(path, text, seen))
            findings.extend(self._debug_code_findings(path, text, seen))
            findings.extend(self._weak_detection_findings(path, text, seen))
        findings.extend(self._obfuscation_assessment(context, source_files))
        findings.extend(self._anti_tamper_assessment(context, source_files))
        return findings[:250]

    def _logging_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        pattern = re.compile(r"\b(Log\.(?:d|i|v|w|e)|System\.out\.print(?:ln)?)\s*\((.*?)\)", re.DOTALL)
        for match in pattern.finditer(text):
            call = match.group(0)
            if not contains_sensitive_word(call):
                continue
            line_number = text.count("\n", 0, match.start()) + 1
            key = f"logging|{path}|{line_number}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.finding(
                    title="Sensitive data may be logged",
                    category=FindingCategory.CODE_SECURITY,
                    severity=Severity.MEDIUM,
                    description="A logging statement references sensitive-looking data.",
                    evidence=call[:300],
                    file_path=str(path),
                    line_number=line_number,
                    code_snippet=line_snippet(text, line_number),
                    risk="Logs may be collected by crash reporters, debugging tools, or compromised devices and expose secrets or personal data.",
                    remediation="Remove sensitive values from logs and enforce production logging policies through code review and CI checks.",
                    owasp_mapping=[
                        OWASPMobileTop10.INADEQUATE_PRIVACY_CONTROLS,
                        OWASPMobileTop10.INSECURE_DATA_STORAGE,
                    ],
                    confidence=Confidence.MEDIUM.value,
                    tags=["logging", "sensitive-data"],
                )
            )
        return findings

    def _webview_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        patterns = [
            (
                "WebView JavaScript enabled",
                r"setJavaScriptEnabled\s*\(\s*true\s*\)",
                Severity.MEDIUM,
                "A WebView enables JavaScript execution.",
                "Enable JavaScript only for trusted content and disable file access unless explicitly required.",
            ),
            (
                "JavaScript interface exposed to WebView",
                r"addJavascriptInterface\s*\(",
                Severity.HIGH,
                "A native JavaScript bridge is exposed to WebView content.",
                "Expose only minimal bridge methods, require trusted origins, and avoid loading attacker-controlled content.",
            ),
            (
                "WebView file access enabled",
                r"setAllowFileAccess\s*\(\s*true\s*\)|setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)",
                Severity.HIGH,
                "WebView file access is enabled.",
                "Disable file access for WebViews that load remote or user-controlled content.",
            ),
        ]
        for title, pattern, severity, description, remediation in patterns:
            for match in re.compile(pattern).finditer(text):
                line_number = text.count("\n", 0, match.start()) + 1
                key = f"{title}|{path}|{line_number}"
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self.finding(
                        title=title,
                        category=FindingCategory.CODE_SECURITY,
                        severity=severity,
                        description=description,
                        evidence=match.group(0),
                        file_path=str(path),
                        line_number=line_number,
                        code_snippet=line_snippet(text, line_number),
                        risk="Unsafe WebView settings can expose native functionality, local files, or authenticated sessions to malicious content.",
                        remediation=remediation,
                        owasp_mapping=[OWASPMobileTop10.INSUFFICIENT_INPUT_VALIDATION],
                        confidence=Confidence.MEDIUM.value,
                        tags=["webview"],
                    )
                )
        return findings

    def _debug_code_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        pattern = re.compile(r"\b(BuildConfig\.DEBUG|TODO\s*SECURITY|FIXME\s*SECURITY|StrictMode\.setThreadPolicy|Debug\.waitForDebugger)\b", re.IGNORECASE)
        for match in pattern.finditer(text):
            line_number = text.count("\n", 0, match.start()) + 1
            key = f"debug|{path}|{line_number}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.finding(
                    title="Debug or security TODO code present",
                    category=FindingCategory.CODE_SECURITY,
                    severity=Severity.LOW,
                    description="Debug or security TODO markers are present in production code artifacts.",
                    evidence=match.group(0),
                    file_path=str(path),
                    line_number=line_number,
                    code_snippet=line_snippet(text, line_number),
                    risk="Debug code can unintentionally weaken security controls or reveal implementation details.",
                    remediation="Remove debug-only behavior from release builds and track security TODOs through engineering work items.",
                    confidence=Confidence.MEDIUM.value,
                    tags=["debug-code"],
                )
            )
        return findings

    def _weak_detection_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        weak_checks = [
            (
                "Weak root detection heuristic",
                r"test-keys|/system/bin/su|/system/xbin/su|Superuser\.apk|isDeviceRooted",
                "Root detection appears to rely on simple static indicators that are commonly bypassed.",
                "Treat root detection as a risk signal, combine multiple signals, and enforce critical authorization server-side.",
            ),
            (
                "Weak emulator detection heuristic",
                r"Build\.FINGERPRINT|Build\.MODEL|goldfish|ranchu|generic_x86|isEmulator",
                "Emulator detection appears to rely on static build strings that are commonly spoofed.",
                "Avoid relying on emulator checks for authorization; use attestation and server-side risk decisions where appropriate.",
            ),
        ]
        for title, pattern, description, remediation in weak_checks:
            for match in re.compile(pattern, re.IGNORECASE).finditer(text):
                line_number = text.count("\n", 0, match.start()) + 1
                key = f"{title}|{path}|{line_number}"
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self.finding(
                        title=title,
                        category=FindingCategory.CODE_SECURITY,
                        severity=Severity.LOW,
                        description=description,
                        evidence=match.group(0),
                        file_path=str(path),
                        line_number=line_number,
                        code_snippet=line_snippet(text, line_number),
                        risk="Client-side environment checks can be patched or spoofed by a determined attacker.",
                        remediation=remediation,
                        owasp_mapping=[OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS],
                        confidence=Confidence.LOW.value,
                        tags=["root-detection", "emulator-detection"],
                    )
                )
        return findings

    def _obfuscation_assessment(self, context: ScanContext, source_files: list[Path]) -> list[Finding]:
        java_like = [path for path in source_files if path.suffix.lower() in {".java", ".kt", ".smali"}]
        if len(java_like) < 20:
            return []
        short_names = 0
        readable_names = 0
        for path in java_like[:2000]:
            stem = path.stem
            if len(stem) <= 2:
                short_names += 1
            elif re.search(r"(Activity|Service|Manager|Repository|Controller|Fragment|Client|Api)", stem):
                readable_names += 1
        if readable_names > short_names * 3 and readable_names > 20:
            return [
                self.finding(
                    title="Low obfuscation indicators",
                    category=FindingCategory.CODE_SECURITY,
                    severity=Severity.LOW,
                    description="Decompiled source contains many readable class names and few obfuscation indicators.",
                    evidence=f"readable_names={readable_names}, short_names={short_names}, files={len(java_like)}",
                    risk="Readable symbols make reverse engineering faster and may expose sensitive business logic.",
                    remediation="Enable R8 or ProGuard for release builds, keep only required public symbols, and combine with integrity checks for high-risk apps.",
                    owasp_mapping=[OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS],
                    confidence=Confidence.LOW.value,
                    tags=["obfuscation", "heuristic"],
                )
            ]
        return []

    def _anti_tamper_assessment(self, context: ScanContext, source_files: list[Path]) -> list[Finding]:
        combined = ""
        markers = [
            "getPackageManager().getPackageInfo",
            "SigningInfo",
            "GET_SIGNATURES",
            "PlayIntegrity",
            "SafetyNet",
            "IntegrityManager",
        ]
        for path in source_files[:500]:
            try:
                combined += read_text_lossy(path, max_bytes=64 * 1024)
            except OSError:
                continue
            if any(marker in combined for marker in markers):
                return []
        return [
            self.finding(
                title="No anti-tamper indicators found",
                category=FindingCategory.CODE_SECURITY,
                severity=Severity.INFO,
                description="No obvious signature verification, Play Integrity, SafetyNet, or tamper-detection markers were found.",
                evidence="No anti-tamper markers detected",
                risk="High-risk apps may benefit from tamper detection, but absence is not automatically a vulnerability.",
                remediation="Evaluate threat model and consider server-side Play Integrity verdicts and release signature validation for high-risk workflows.",
                owasp_mapping=[OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS],
                confidence=Confidence.LOW.value,
                tags=["anti-tamper", "heuristic"],
            )
        ]

