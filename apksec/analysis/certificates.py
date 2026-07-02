from __future__ import annotations

from datetime import UTC, datetime

from apksec.analysis.base import Analyzer
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext


class CertificateAnalyzer(Analyzer):
    name = "certificates"
    description = "Reviews APK signing certificate metadata and signing hygiene indicators."

    def analyze(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.metadata.certificates:
            return [
                self.finding(
                    title="No signing certificate metadata parsed",
                    category=FindingCategory.CERTIFICATE,
                    severity=Severity.INFO,
                    description="No signing certificate metadata could be parsed from the APK certificate containers.",
                    evidence="META-INF certificate metadata unavailable or unsupported signature scheme",
                    risk="Modern APK Signature Scheme v2/v3 metadata may require additional tooling to inspect fully.",
                    remediation="Verify signing certificate details with `apksigner verify --print-certs` during release review.",
                    owasp_mapping=[OWASPMobileTop10.INADEQUATE_SUPPLY_CHAIN_SECURITY],
                    confidence=Confidence.LOW.value,
                    tags=["certificate"],
                )
            ]

        for cert in context.metadata.certificates:
            subject_issuer = f"{cert.subject} {cert.issuer}".lower()
            if "android debug" in subject_issuer or "debug" in cert.file_name.lower():
                findings.append(
                    self.finding(
                        title="Debug signing certificate indicator",
                        category=FindingCategory.CERTIFICATE,
                        severity=Severity.HIGH,
                        description="The APK signing certificate appears to be a debug certificate.",
                        evidence=f"{cert.file_name} {cert.subject}",
                        risk="Debug-signed APKs should not be released because debug keys are widely known and unsuitable for production trust.",
                        remediation="Sign release builds with protected production signing keys and enforce release signing in CI/CD.",
                        owasp_mapping=[OWASPMobileTop10.INADEQUATE_SUPPLY_CHAIN_SECURITY],
                        confidence=Confidence.MEDIUM.value,
                        tags=["certificate", "debug"],
                    )
                )
            if cert.signature_algorithm.lower() in {"md5", "sha1"}:
                findings.append(
                    self.finding(
                        title="Weak certificate signature algorithm",
                        category=FindingCategory.CERTIFICATE,
                        severity=Severity.MEDIUM,
                        description="The signing certificate uses a weak or deprecated hash algorithm.",
                        evidence=cert.signature_algorithm,
                        risk="Weak certificate algorithms reduce trust assurance and may fail modern platform requirements.",
                        remediation="Use modern signing certificates with SHA-256 or stronger signature algorithms.",
                        owasp_mapping=[OWASPMobileTop10.INADEQUATE_SUPPLY_CHAIN_SECURITY],
                        confidence=Confidence.HIGH.value,
                        tags=["certificate", "weak-signature"],
                    )
                )
            if cert.not_after:
                try:
                    expires = datetime.fromisoformat(cert.not_after)
                    if expires < datetime.now(UTC):
                        findings.append(
                            self.finding(
                                title="Signing certificate is expired",
                                category=FindingCategory.CERTIFICATE,
                                severity=Severity.MEDIUM,
                                description="The APK signing certificate appears to be expired.",
                                evidence=f"not_after={cert.not_after}",
                                risk="Expired signing material can disrupt distribution and supply-chain trust workflows.",
                                remediation="Rotate signing certificates according to platform guidance and maintain key lifecycle documentation.",
                                owasp_mapping=[OWASPMobileTop10.INADEQUATE_SUPPLY_CHAIN_SECURITY],
                                confidence=Confidence.HIGH.value,
                                tags=["certificate", "expired"],
                            )
                        )
                except ValueError:
                    pass
        return findings

