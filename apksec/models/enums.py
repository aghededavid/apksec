from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 3,
            Severity.HIGH: 7,
            Severity.CRITICAL: 10,
        }[self]


class FindingCategory(StrEnum):
    MANIFEST = "manifest"
    SECRETS = "secrets"
    NETWORK = "network"
    DATA_STORAGE = "data_storage"
    CRYPTOGRAPHY = "cryptography"
    CODE_SECURITY = "code_security"
    CERTIFICATE = "certificate"
    NATIVE = "native"
    SUPPLY_CHAIN = "supply_chain"
    PRIVACY = "privacy"
    CONFIGURATION = "configuration"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ReportFormat(StrEnum):
    HTML = "html"
    PDF = "pdf"
    JSON = "json"
    MARKDOWN = "markdown"


class OWASPMobileTop10(StrEnum):
    IMPROPER_CREDENTIAL_USAGE = "M1: Improper Credential Usage"
    INADEQUATE_SUPPLY_CHAIN_SECURITY = "M2: Inadequate Supply Chain Security"
    INSECURE_AUTHENTICATION = "M3: Insecure Authentication"
    INSUFFICIENT_INPUT_VALIDATION = "M4: Insufficient Input/Output Validation"
    INSECURE_COMMUNICATION = "M5: Insecure Communication"
    INADEQUATE_PRIVACY_CONTROLS = "M6: Inadequate Privacy Controls"
    INSUFFICIENT_BINARY_PROTECTIONS = "M7: Insufficient Binary Protections"
    SECURITY_MISCONFIGURATION = "M8: Security Misconfiguration"
    INSECURE_DATA_STORAGE = "M9: Insecure Data Storage"
    WEAK_CRYPTOGRAPHY = "M10: Insufficient Cryptography"

