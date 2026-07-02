from __future__ import annotations

from apksec.models.enums import OWASPMobileTop10, Severity


DANGEROUS_PERMISSIONS: dict[str, Severity] = {
    "android.permission.READ_SMS": Severity.HIGH,
    "android.permission.RECEIVE_SMS": Severity.HIGH,
    "android.permission.SEND_SMS": Severity.HIGH,
    "android.permission.READ_CONTACTS": Severity.MEDIUM,
    "android.permission.WRITE_CONTACTS": Severity.MEDIUM,
    "android.permission.ACCESS_FINE_LOCATION": Severity.MEDIUM,
    "android.permission.ACCESS_COARSE_LOCATION": Severity.MEDIUM,
    "android.permission.CAMERA": Severity.MEDIUM,
    "android.permission.RECORD_AUDIO": Severity.MEDIUM,
    "android.permission.READ_EXTERNAL_STORAGE": Severity.MEDIUM,
    "android.permission.WRITE_EXTERNAL_STORAGE": Severity.MEDIUM,
    "android.permission.MANAGE_EXTERNAL_STORAGE": Severity.HIGH,
    "android.permission.READ_PHONE_STATE": Severity.MEDIUM,
    "android.permission.REQUEST_INSTALL_PACKAGES": Severity.HIGH,
    "android.permission.SYSTEM_ALERT_WINDOW": Severity.HIGH,
    "android.permission.BIND_ACCESSIBILITY_SERVICE": Severity.HIGH,
}


CATEGORY_OWASP_MAP = {
    "manifest": [OWASPMobileTop10.SECURITY_MISCONFIGURATION],
    "secrets": [OWASPMobileTop10.IMPROPER_CREDENTIAL_USAGE],
    "network": [OWASPMobileTop10.INSECURE_COMMUNICATION],
    "data_storage": [OWASPMobileTop10.INSECURE_DATA_STORAGE],
    "cryptography": [OWASPMobileTop10.WEAK_CRYPTOGRAPHY],
    "code_security": [OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS],
    "certificate": [OWASPMobileTop10.INADEQUATE_SUPPLY_CHAIN_SECURITY],
    "native": [OWASPMobileTop10.INSUFFICIENT_BINARY_PROTECTIONS],
    "privacy": [OWASPMobileTop10.INADEQUATE_PRIVACY_CONTROLS],
}


DEFAULT_REMEDIATION = {
    "manifest": "Apply least privilege to manifest declarations and disable production-unsafe Android flags.",
    "secrets": "Remove embedded credentials, rotate exposed values, and use secure runtime authorization patterns.",
    "network": "Enforce HTTPS, remove insecure certificate validation code, and use a hardened network security configuration.",
    "data_storage": "Store sensitive data only when necessary and protect it with Android Keystore-backed encryption.",
    "cryptography": "Replace weak algorithms and modes with modern, authenticated cryptography using strong random values.",
    "code_security": "Remove debug behavior, harden WebView usage, reduce sensitive logging, and add binary protections where appropriate.",
    "certificate": "Sign releases with protected production keys and monitor certificate expiration and algorithm strength.",
    "native": "Review native code for memory-safety risks and avoid embedding secrets or unsafe command execution primitives.",
}


CVSS_BY_SEVERITY = {
    Severity.INFO: 0.0,
    Severity.LOW: 3.1,
    Severity.MEDIUM: 5.4,
    Severity.HIGH: 7.5,
    Severity.CRITICAL: 9.1,
}

