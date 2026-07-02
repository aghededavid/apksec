from __future__ import annotations

from collections import Counter

from apksec.models.enums import FindingCategory, Severity
from apksec.models.finding import Finding
from apksec.models.scan import APKMetadata, ScanSummary
from apksec.rules.security_rules import CVSS_BY_SEVERITY, DEFAULT_REMEDIATION


class LocalAIAnalysisEngine:
    """Deterministic local analysis engine for risk explanation and prioritization.

    The engine intentionally avoids sending APK content or findings to external
    services. It applies security-review heuristics to produce professional
    explanations, CVSS estimates, and executive summaries.
    """

    def enrich_findings(self, findings: list[Finding]) -> list[Finding]:
        for finding in findings:
            if finding.cvss_score <= 0:
                finding.cvss_score = self.estimate_cvss(finding)
            if not finding.cvss_vector:
                finding.cvss_vector = self.cvss_vector(finding)
            if not finding.risk:
                finding.risk = self.risk_explanation(finding)
            if not finding.remediation:
                finding.remediation = DEFAULT_REMEDIATION.get(finding.category.value, "")
        return sorted(
            findings,
            key=lambda item: (item.severity.weight, item.cvss_score, item.confidence.value),
            reverse=True,
        )

    def summarize(self, findings: list[Finding], metadata: APKMetadata) -> ScanSummary:
        severity_counts = Counter(finding.severity.value for finding in findings)
        category_counts = Counter(finding.category.value for finding in findings)
        risk_score = self._risk_score(findings)
        top_categories = ", ".join(
            category.replace("_", " ") for category, _ in category_counts.most_common(3)
        )
        app_label = metadata.app_name or metadata.package_name or "the assessed APK"
        if findings:
            executive = (
                f"APKSec identified {len(findings)} static-analysis findings in {app_label}. "
                f"The most prominent risk areas are {top_categories or 'notable security patterns'}. "
                "Prioritize confirmed critical and high findings, especially exposed credentials, insecure communication, "
                "debuggable builds, exported components, and weak cryptography."
            )
        else:
            executive = (
                f"APKSec did not identify reportable static-analysis findings in {app_label}. "
                "This does not replace manual review, dynamic testing, or backend authorization assessment."
            )
        return ScanSummary(
            total_findings=len(findings),
            severity_counts=dict(severity_counts),
            category_counts=dict(category_counts),
            risk_score=risk_score,
            executive_summary=executive,
            priority_recommendations=self.priority_recommendations(findings),
        )

    def estimate_cvss(self, finding: Finding) -> float:
        base = CVSS_BY_SEVERITY.get(finding.severity, 0.0)
        if finding.category in {FindingCategory.SECRETS, FindingCategory.NETWORK}:
            base += 0.4
        if finding.category == FindingCategory.CRYPTOGRAPHY and finding.severity == Severity.HIGH:
            base += 0.2
        if finding.confidence.value == "low":
            base -= 0.5
        return max(0.0, min(10.0, round(base, 1)))

    def cvss_vector(self, finding: Finding) -> str:
        if finding.severity in {Severity.CRITICAL, Severity.HIGH}:
            impact = "H"
        elif finding.severity == Severity.MEDIUM:
            impact = "L"
        else:
            impact = "N"
        attack_vector = "N" if finding.category in {FindingCategory.NETWORK, FindingCategory.SECRETS} else "L"
        privileges = "N" if finding.category in {FindingCategory.MANIFEST, FindingCategory.NETWORK} else "L"
        return f"CVSS:3.1/AV:{attack_vector}/AC:L/PR:{privileges}/UI:N/S:U/C:{impact}/I:{impact}/A:N"

    def risk_explanation(self, finding: Finding) -> str:
        explanations = {
            FindingCategory.SECRETS: "Embedded secrets can be extracted from APKs and reused outside the intended mobile client.",
            FindingCategory.NETWORK: "Insecure communication patterns can expose data or allow traffic manipulation on hostile networks.",
            FindingCategory.DATA_STORAGE: "Local storage weaknesses can expose sensitive data on compromised, rooted, or backed-up devices.",
            FindingCategory.CRYPTOGRAPHY: "Weak cryptography can undermine confidentiality, integrity, or authentication controls.",
            FindingCategory.MANIFEST: "Manifest misconfigurations can expose app components or unsafe platform behavior.",
            FindingCategory.CODE_SECURITY: "Code-level weaknesses can increase reverse-engineering, data leakage, or client-side bypass risk.",
            FindingCategory.CERTIFICATE: "Signing certificate issues can weaken supply-chain assurance and release integrity.",
            FindingCategory.NATIVE: "Native code patterns may introduce memory-safety, command execution, or hidden communication risks.",
        }
        return explanations.get(finding.category, "The finding may increase application security risk and should be validated.")

    def priority_recommendations(self, findings: list[Finding]) -> list[str]:
        recommendations: list[str] = []
        categories = {finding.category for finding in findings if finding.severity.weight >= Severity.MEDIUM.weight}
        if FindingCategory.SECRETS in categories:
            recommendations.append("Rotate exposed credentials and remove secrets from APK artifacts.")
        if FindingCategory.NETWORK in categories:
            recommendations.append("Enforce HTTPS, remove TLS validation bypasses, and review SSL pinning requirements.")
        if FindingCategory.MANIFEST in categories:
            recommendations.append("Harden manifest settings, especially exported components, debug flags, backup, and permissions.")
        if FindingCategory.CRYPTOGRAPHY in categories:
            recommendations.append("Replace weak cryptography with modern authenticated encryption and secure randomness.")
        if FindingCategory.DATA_STORAGE in categories:
            recommendations.append("Move sensitive local data into Android Keystore-backed encrypted storage.")
        if not recommendations and findings:
            recommendations.append("Review low-confidence heuristic findings and confirm risk through manual validation.")
        return recommendations[:6]

    @staticmethod
    def _risk_score(findings: list[Finding]) -> int:
        if not findings:
            return 0
        raw = sum(finding.severity.weight for finding in findings)
        capped = min(100, raw)
        critical_bonus = min(20, 5 * sum(1 for item in findings if item.severity == Severity.CRITICAL))
        high_bonus = min(15, 2 * sum(1 for item in findings if item.severity == Severity.HIGH))
        return min(100, capped + critical_bonus + high_bonus)

