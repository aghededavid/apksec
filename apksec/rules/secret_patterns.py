from __future__ import annotations

from dataclasses import dataclass

from apksec.models.enums import Confidence, Severity


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: str
    severity: Severity
    confidence: Confidence
    description: str
    remediation: str


SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(
        name="AWS access key",
        regex=r"\b(AKI[AP][A-Z0-9]{16})\b",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description="An AWS access key identifier appears to be embedded in the application.",
        remediation="Remove the key from the APK, rotate the credential, and use a backend token broker or short-lived credentials.",
    ),
    SecretPattern(
        name="AWS secret key assignment",
        regex=r"(?i)\baws(.{0,20})?(secret|access).{0,20}['\"]([A-Za-z0-9/+=]{32,})['\"]",
        severity=Severity.CRITICAL,
        confidence=Confidence.MEDIUM,
        description="Potential AWS secret material is assigned in application code or resources.",
        remediation="Rotate exposed AWS credentials and move privileged cloud access to a trusted backend service.",
    ),
    SecretPattern(
        name="Google API key",
        regex=r"\b(AIza[0-9A-Za-z\-_]{35})\b",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description="A Google API key appears to be hardcoded in the APK.",
        remediation="Restrict the key by package name and SHA-256 certificate fingerprint, rotate if abused, and avoid embedding unrestricted keys.",
    ),
    SecretPattern(
        name="Firebase database URL",
        regex=r"https://[A-Za-z0-9\-]+\.firebaseio\.com",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        description="A Firebase Realtime Database endpoint is exposed in the application.",
        remediation="Review Firebase rules for least privilege and ensure authentication and authorization are enforced server-side.",
    ),
    SecretPattern(
        name="JWT token",
        regex=r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description="A JSON Web Token appears to be embedded in the application artifact.",
        remediation="Revoke the token, move token issuance to runtime authentication, and prevent production tokens from being packaged.",
    ),
    SecretPattern(
        name="Private key block",
        regex=r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description="A private key marker is present in application files.",
        remediation="Remove the private key from the APK immediately, rotate associated certificates or credentials, and use secure key storage.",
    ),
    SecretPattern(
        name="OAuth client secret",
        regex=r"(?i)\b(client_secret|oauth_secret)\b\s*[:=]\s*['\"]([^'\"]{12,})['\"]",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        description="A potential OAuth client secret is hardcoded in the APK.",
        remediation="Treat mobile clients as public clients, remove embedded client secrets, rotate exposed secrets, and use PKCE.",
    ),
    SecretPattern(
        name="Database credential",
        regex=r"(?i)\b(db_password|database_password|jdbc_password|mongo_uri|postgres://|mysql://)\b\s*[:=]?\s*['\"]?([^'\"\s]{8,})",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        description="A database credential or connection string appears to be present in the APK.",
        remediation="Never connect mobile apps directly to privileged databases; rotate credentials and proxy access through an authenticated API.",
    ),
    SecretPattern(
        name="Slack token",
        regex=r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description="A Slack token appears to be embedded in the APK.",
        remediation="Revoke the token in Slack, investigate usage, and move bot or workspace tokens to backend infrastructure.",
    ),
    SecretPattern(
        name="Generic secret assignment",
        regex=r"(?i)\b(api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{16,})['\"]",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        description="A value with a sensitive variable name is hardcoded in code or resources.",
        remediation="Validate whether the value is sensitive, remove production secrets from source, and fetch secrets through authenticated runtime flows.",
    ),
]

