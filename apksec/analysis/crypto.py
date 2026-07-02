from __future__ import annotations

import re
from pathlib import Path

from apksec.analysis.base import Analyzer, iter_text_files
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext
from apksec.utils.fs import line_snippet, read_text_lossy


CRYPTO_PATTERNS = [
    (
        "MD5 hashing used",
        r"MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]|DigestUtils\.md5|MD5CryptoServiceProvider",
        Severity.HIGH,
        "MD5 is cryptographically broken and should not be used for integrity or security decisions.",
        "Use SHA-256 or SHA-512 for non-password hashing, and use Argon2id, bcrypt, scrypt, or PBKDF2 for passwords.",
    ),
    (
        "SHA-1 hashing used",
        r"MessageDigest\.getInstance\s*\(\s*['\"]SHA-?1['\"]|DigestUtils\.sha1|SHA1CryptoServiceProvider",
        Severity.MEDIUM,
        "SHA-1 is deprecated for collision-resistant security use cases.",
        "Use SHA-256 or stronger algorithms and avoid SHA-1 for signatures, integrity checks, or certificate validation.",
    ),
    (
        "DES encryption referenced",
        r"Cipher\.getInstance\s*\(\s*['\"][^'\"]*DES[^'\"]*['\"]|\bDESede\b|\bDES\b",
        Severity.HIGH,
        "DES or 3DES encryption appears to be referenced.",
        "Use AES-GCM or ChaCha20-Poly1305 with strong keys and authenticated encryption.",
    ),
    (
        "RC4 encryption referenced",
        r"\bRC4\b|ARC4",
        Severity.HIGH,
        "RC4 is a broken stream cipher and should not be used.",
        "Replace RC4 with authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
    ),
    (
        "AES ECB mode used",
        r"Cipher\.getInstance\s*\(\s*['\"][^'\"]*AES/ECB[^'\"]*['\"]",
        Severity.HIGH,
        "AES ECB mode leaks plaintext patterns and is not semantically secure.",
        "Use AES-GCM with a unique random nonce for each encryption operation.",
    ),
    (
        "Predictable random number generator",
        r"\bnew\s+Random\s*\(|java\.util\.Random|Math\.random\s*\(",
        Severity.MEDIUM,
        "A predictable random number generator is used in code that may be security-sensitive.",
        "Use `SecureRandom` for tokens, keys, nonces, salts, and other security-sensitive random values.",
    ),
]


class CryptoAnalyzer(Analyzer):
    name = "crypto"
    description = "Detects weak algorithms, insecure modes, hardcoded keys, and predictable randomness."

    def analyze(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for path in iter_text_files(context):
            try:
                text = read_text_lossy(path)
            except OSError:
                continue
            findings.extend(self._crypto_pattern_findings(path, text, seen))
            findings.extend(self._hardcoded_key_findings(path, text, seen))
            findings.extend(self._static_iv_findings(path, text, seen))
        return findings[:200]

    def _crypto_pattern_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        for title, pattern, severity, description, remediation in CRYPTO_PATTERNS:
            for match in re.compile(pattern, re.IGNORECASE).finditer(text):
                line_number = text.count("\n", 0, match.start()) + 1
                key = f"{title}|{path}|{line_number}"
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self.finding(
                        title=title,
                        category=FindingCategory.CRYPTOGRAPHY,
                        severity=severity,
                        description=description,
                        evidence=match.group(0)[:300],
                        file_path=str(path),
                        line_number=line_number,
                        code_snippet=line_snippet(text, line_number),
                        risk="Weak cryptography can expose sensitive data or invalidate security controls.",
                        remediation=remediation,
                        owasp_mapping=[OWASPMobileTop10.WEAK_CRYPTOGRAPHY],
                        confidence=Confidence.MEDIUM.value,
                        tags=["crypto"],
                    )
                )
        return findings

    def _hardcoded_key_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        pattern = re.compile(
            r"(?i)(SecretKeySpec|IvParameterSpec|PBEKeySpec|KeyGenerator|Mac\.getInstance).*?['\"]([A-Za-z0-9+/=_-]{8,})['\"]"
        )
        for match in pattern.finditer(text):
            value = match.group(2)
            if len(value) < 8:
                continue
            line_number = text.count("\n", 0, match.start()) + 1
            key = f"hardcoded-key|{path}|{line_number}|{value[:8]}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.finding(
                    title="Hardcoded cryptographic material",
                    category=FindingCategory.CRYPTOGRAPHY,
                    severity=Severity.HIGH,
                    description="Cryptographic APIs appear to be initialized with hardcoded key or IV material.",
                    evidence=f"{match.group(1)} with literal value",
                    file_path=str(path),
                    line_number=line_number,
                    code_snippet=line_snippet(text, line_number).replace(value, value[:3] + "..."),
                    risk="Hardcoded keys can be recovered through reverse engineering and used to decrypt or forge protected data.",
                    remediation="Generate keys at runtime, store long-term keys in Android Keystore, and never embed production cryptographic secrets in APKs.",
                    owasp_mapping=[
                        OWASPMobileTop10.WEAK_CRYPTOGRAPHY,
                        OWASPMobileTop10.IMPROPER_CREDENTIAL_USAGE,
                    ],
                    confidence=Confidence.MEDIUM.value,
                    tags=["crypto", "hardcoded-key"],
                )
            )
        return findings

    def _static_iv_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        pattern = re.compile(r"new\s+IvParameterSpec\s*\(\s*(?:new\s+byte\[\]|['\"]|[A-Za-z0-9_]+\.getBytes)")
        for match in pattern.finditer(text):
            line_number = text.count("\n", 0, match.start()) + 1
            key = f"static-iv|{path}|{line_number}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.finding(
                    title="Static IV may be used",
                    category=FindingCategory.CRYPTOGRAPHY,
                    severity=Severity.MEDIUM,
                    description="An IV appears to be constructed from static data.",
                    evidence=match.group(0),
                    file_path=str(path),
                    line_number=line_number,
                    code_snippet=line_snippet(text, line_number),
                    risk="Static IVs can break confidentiality guarantees for repeated encryption operations.",
                    remediation="Generate a unique random IV or nonce for every encryption operation and store it alongside ciphertext.",
                    owasp_mapping=[OWASPMobileTop10.WEAK_CRYPTOGRAPHY],
                    confidence=Confidence.MEDIUM.value,
                    tags=["crypto", "iv"],
                )
            )
        return findings

