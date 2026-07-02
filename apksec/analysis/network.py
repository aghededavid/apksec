from __future__ import annotations

import re
from pathlib import Path
from xml.etree import ElementTree

from apksec.analysis.base import Analyzer, iter_text_files
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext
from apksec.utils.fs import line_snippet, read_text_lossy


HTTP_URL = re.compile(r"\bhttp://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
SSL_BYPASS_PATTERNS = [
    (
        "Insecure HostnameVerifier",
        r"(?s)HostnameVerifier\s*\([^)]*\).*?return\s+true",
        "Hostname verification appears to be bypassed.",
    ),
    (
        "Allow-all hostname verifier",
        r"ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(\s*\(?\s*.*return\s+true",
        "An allow-all hostname verifier disables hostname validation.",
    ),
    (
        "TrustManager accepts all certificates",
        r"(?s)checkServerTrusted\s*\([^)]*\)\s*\{\s*\}",
        "A TrustManager implementation appears to accept server certificates without validation.",
    ),
    (
        "WebView SSL errors ignored",
        r"onReceivedSslError\s*\([^)]*\).*?handler\.proceed\s*\(",
        "WebView SSL errors appear to be ignored.",
    ),
]


class NetworkAnalyzer(Analyzer):
    name = "network"
    description = "Detects insecure communication, cleartext endpoints, TLS weaknesses, and SSL validation bypasses."

    def analyze(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._network_security_config_findings(context))
        findings.extend(self._source_network_findings(context))
        findings.extend(self._ssl_pinning_assessment(context))
        return findings

    def _network_security_config_findings(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        config_ref = context.metadata.network_security_config
        if not config_ref:
            return findings
        file_name = config_ref.split("/")[-1].replace("@xml/", "") + ".xml"
        candidates = list(context.apktool_dir.rglob(file_name))
        for path in candidates:
            try:
                root = ElementTree.parse(path).getroot()
            except (ElementTree.ParseError, OSError):
                continue
            xml_text = read_text_lossy(path)
            if 'cleartextTrafficPermitted="true"' in xml_text:
                findings.append(
                    self.finding(
                        title="Network security config permits cleartext traffic",
                        category=FindingCategory.NETWORK,
                        severity=Severity.HIGH,
                        description="The network security configuration explicitly permits cleartext traffic.",
                        evidence='cleartextTrafficPermitted="true"',
                        file_path=str(path),
                        code_snippet=xml_text[:800],
                        risk="HTTP traffic can be intercepted or modified by network attackers.",
                        remediation="Set cleartext traffic to false and use HTTPS for every production endpoint.",
                        owasp_mapping=[OWASPMobileTop10.INSECURE_COMMUNICATION],
                        confidence=Confidence.HIGH.value,
                        tags=["cleartext", "network-security-config"],
                    )
                )
            for anchors in root.iter("certificates"):
                src = anchors.attrib.get("src", "")
                if src == "user":
                    findings.append(
                        self.finding(
                            title="User certificate authorities trusted",
                            category=FindingCategory.NETWORK,
                            severity=Severity.MEDIUM,
                            description="The network security configuration trusts user-installed certificate authorities.",
                            evidence='certificates src="user"',
                            file_path=str(path),
                            risk="User-installed or malicious profiles may intercept application TLS traffic.",
                            remediation="Trust only system CAs for production traffic unless there is a documented enterprise requirement.",
                            confidence=Confidence.MEDIUM.value,
                            tags=["tls", "user-ca"],
                        )
                    )
        return findings

    def _source_network_findings(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for path in iter_text_files(context):
            try:
                text = read_text_lossy(path)
            except OSError:
                continue
            for match in HTTP_URL.finditer(text):
                url = match.group(0).rstrip('"\')>,;')
                if url.startswith("http://schemas.android.com"):
                    continue
                line_number = text.count("\n", 0, match.start()) + 1
                key = f"http|{path}|{line_number}|{url}"
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self.finding(
                        title="HTTP endpoint referenced",
                        category=FindingCategory.NETWORK,
                        severity=Severity.MEDIUM,
                        description="The application references a cleartext HTTP endpoint.",
                        evidence=url,
                        file_path=str(path),
                        line_number=line_number,
                        code_snippet=line_snippet(text, line_number),
                        risk="Requests to HTTP endpoints are vulnerable to interception and tampering.",
                        remediation="Migrate the endpoint to HTTPS and enforce cleartext traffic blocking in manifest and network security config.",
                        confidence=Confidence.HIGH.value,
                        tags=["http", "endpoint"],
                    )
                )
            for title, pattern, description in SSL_BYPASS_PATTERNS:
                for match in re.compile(pattern, re.IGNORECASE).finditer(text):
                    line_number = text.count("\n", 0, match.start()) + 1
                    key = f"{title}|{path}|{line_number}"
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        self.finding(
                            title=title,
                            category=FindingCategory.NETWORK,
                            severity=Severity.HIGH,
                            description=description,
                            evidence=match.group(0)[:300],
                            file_path=str(path),
                            line_number=line_number,
                            code_snippet=line_snippet(text, line_number),
                            risk="Bypassing TLS certificate or hostname validation enables man-in-the-middle attacks.",
                            remediation="Use platform default TLS validation and remove custom trust managers unless they enforce strict validation.",
                            confidence=Confidence.MEDIUM.value,
                            tags=["tls", "certificate-validation"],
                        )
                    )
            findings.extend(self._weak_tls_patterns(path, text, seen))
        return findings

    def _weak_tls_patterns(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        pattern = re.compile(r"\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\b|TLSv1\.1)\b")
        for match in pattern.finditer(text):
            line_number = text.count("\n", 0, match.start()) + 1
            key = f"weak-tls|{path}|{line_number}|{match.group(1)}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.finding(
                    title="Weak TLS protocol referenced",
                    category=FindingCategory.NETWORK,
                    severity=Severity.MEDIUM,
                    description="The code references a deprecated SSL/TLS protocol version.",
                    evidence=match.group(1),
                    file_path=str(path),
                    line_number=line_number,
                    code_snippet=line_snippet(text, line_number),
                    risk="Deprecated protocol versions may allow downgrade or cryptographic attacks.",
                    remediation="Require TLS 1.2 or TLS 1.3 and remove explicit weak protocol configuration.",
                    confidence=Confidence.MEDIUM.value,
                    tags=["tls", "weak-protocol"],
                )
            )
        return findings

    def _ssl_pinning_assessment(self, context: ScanContext) -> list[Finding]:
        text_blob = ""
        for path in iter_text_files(context, max_size_bytes=512 * 1024):
            try:
                text_blob += "\n" + read_text_lossy(path, max_bytes=512 * 1024)
            except OSError:
                continue
            if len(text_blob) > 5 * 1024 * 1024:
                break
        has_network_refs = bool(HTTP_URL.search(text_blob)) or "https://" in text_blob
        pinning_markers = [
            "CertificatePinner",
            "pin-sha256",
            "network-security-config",
            "TrustKit",
            "PinningTrustManager",
        ]
        has_pinning = any(marker in text_blob for marker in pinning_markers)
        if has_network_refs and not has_pinning:
            return [
                self.finding(
                    title="No SSL pinning indicators found",
                    category=FindingCategory.NETWORK,
                    severity=Severity.LOW,
                    description="The app contains network endpoint references, but no obvious SSL pinning implementation was found.",
                    evidence="No CertificatePinner, pin-sha256, TrustKit, or pinning markers detected",
                    risk="High-risk applications may require certificate pinning to reduce exposure to compromised CAs or hostile networks.",
                    remediation="Assess the app's threat model; implement well-maintained certificate pinning for high-risk traffic and include a safe pin rotation strategy.",
                    confidence=Confidence.LOW.value,
                    tags=["ssl-pinning", "heuristic"],
                )
            ]
        return []

