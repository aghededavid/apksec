from __future__ import annotations

from apksec.analysis.base import Analyzer
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext
from apksec.rules.security_rules import DANGEROUS_PERMISSIONS


class ManifestAnalyzer(Analyzer):
    name = "manifest"
    description = "Detects insecure AndroidManifest.xml settings and risky component exposure."

    def analyze(self, context: ScanContext) -> list[Finding]:
        metadata = context.metadata
        findings: list[Finding] = []

        if metadata.debuggable is True:
            findings.append(
                self.finding(
                    title="Application is debuggable",
                    category=FindingCategory.MANIFEST,
                    severity=Severity.HIGH,
                    description="The release manifest enables `android:debuggable`, allowing debug attachment and increasing reverse-engineering risk.",
                    evidence="android:debuggable=\"true\"",
                    file_path=self._manifest_file(context),
                    risk="Attackers with device access can attach debuggers, inspect runtime state, and bypass some security assumptions.",
                    remediation="Disable `android:debuggable` for release builds and enforce release signing build variants in CI.",
                    owasp_mapping=[
                        OWASPMobileTop10.SECURITY_MISCONFIGURATION,
                        OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS,
                    ],
                    confidence=Confidence.HIGH.value,
                    tags=["debuggable", "manifest"],
                )
            )

        if metadata.allow_backup is True:
            findings.append(
                self.finding(
                    title="Application backup is enabled",
                    category=FindingCategory.MANIFEST,
                    severity=Severity.MEDIUM,
                    description="The app allows Android backup, which may expose app data through device backup mechanisms.",
                    evidence="android:allowBackup=\"true\"",
                    file_path=self._manifest_file(context),
                    risk="Sensitive local app data may be copied from a device backup if backup rules are not tightly scoped.",
                    remediation="Set `android:allowBackup=\"false\"` for sensitive applications or define restrictive backup rules.",
                    owasp_mapping=[OWASPMobileTop10.INSECURE_DATA_STORAGE],
                    confidence=Confidence.HIGH.value,
                    tags=["backup", "manifest"],
                )
            )

        if metadata.uses_cleartext_traffic is True:
            findings.append(
                self.finding(
                    title="Cleartext traffic is allowed",
                    category=FindingCategory.NETWORK,
                    severity=Severity.HIGH,
                    description="The manifest allows HTTP cleartext traffic for the application.",
                    evidence="android:usesCleartextTraffic=\"true\"",
                    file_path=self._manifest_file(context),
                    risk="Network attackers can observe or modify traffic sent over HTTP.",
                    remediation="Set `usesCleartextTraffic` to false and migrate all endpoints to HTTPS.",
                    owasp_mapping=[OWASPMobileTop10.INSECURE_COMMUNICATION],
                    confidence=Confidence.HIGH.value,
                    tags=["cleartext", "manifest"],
                )
            )

        for component in metadata.components:
            if component.exported is True and not component.permission:
                severity = Severity.HIGH if component.component_type == "provider" else Severity.MEDIUM
                findings.append(
                    self.finding(
                        title=f"Exported {component.component_type} without permission",
                        category=FindingCategory.MANIFEST,
                        severity=severity,
                        description="An exported Android component does not require a caller permission.",
                        evidence=f"{component.component_type} {component.name}",
                        file_path=component.file_path or self._manifest_file(context),
                        risk="Other applications on the device may invoke the component and reach unintended functionality or data.",
                        remediation="Set `android:exported=\"false\"` unless external access is required; otherwise require a signature-level permission.",
                        owasp_mapping=[
                            OWASPMobileTop10.SECURITY_MISCONFIGURATION,
                            OWASPMobileTop10.INSUFFICIENT_INPUT_VALIDATION,
                        ],
                        confidence=Confidence.HIGH.value,
                        tags=["exported-component", component.component_type],
                    )
                )

        for permission in sorted(set(metadata.permissions)):
            severity = DANGEROUS_PERMISSIONS.get(permission)
            if severity is None:
                continue
            findings.append(
                self.finding(
                    title="Dangerous permission requested",
                    category=FindingCategory.PRIVACY,
                    severity=severity,
                    description="The application requests a dangerous or privacy-sensitive Android permission.",
                    evidence=permission,
                    file_path=self._manifest_file(context),
                    risk="Excessive permissions increase privacy exposure and post-compromise impact.",
                    remediation="Remove permissions that are not required and gate sensitive capabilities behind runtime consent and clear user value.",
                    owasp_mapping=[
                        OWASPMobileTop10.INADEQUATE_PRIVACY_CONTROLS,
                        OWASPMobileTop10.SECURITY_MISCONFIGURATION,
                    ],
                    confidence=Confidence.MEDIUM.value,
                    tags=["permission", "privacy"],
                )
            )

        for permission in metadata.custom_permissions:
            findings.append(
                self.finding(
                    title="Custom permission declared",
                    category=FindingCategory.MANIFEST,
                    severity=Severity.LOW,
                    description="The app declares a custom permission that should be reviewed for protection level and usage.",
                    evidence=permission,
                    file_path=self._manifest_file(context),
                    risk="Weak custom permission protection levels can expose privileged app functionality to other apps.",
                    remediation="Use `signature` protection level for sensitive custom permissions and verify enforcement on exported components.",
                    confidence=Confidence.MEDIUM.value,
                    tags=["custom-permission"],
                )
            )

        return findings

    @staticmethod
    def _manifest_file(context: ScanContext) -> str:
        decoded = context.apktool_dir / "AndroidManifest.xml"
        if decoded.exists():
            return str(decoded)
        extracted = context.extracted_dir / "AndroidManifest.xml"
        return str(extracted)

