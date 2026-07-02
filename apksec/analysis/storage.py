from __future__ import annotations

import re
from pathlib import Path

from apksec.analysis.base import Analyzer, iter_text_files
from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity
from apksec.models.finding import Finding
from apksec.models.scan import ScanContext
from apksec.utils.fs import line_snippet, read_text_lossy
from apksec.utils.text import contains_sensitive_word


STORAGE_PATTERNS = [
    (
        "World-readable SharedPreferences",
        r"MODE_WORLD_READABLE",
        Severity.HIGH,
        "The app uses world-readable SharedPreferences mode.",
        "Use `MODE_PRIVATE` and migrate sensitive values to EncryptedSharedPreferences or Android Keystore-backed storage.",
    ),
    (
        "World-writable SharedPreferences",
        r"MODE_WORLD_WRITEABLE|MODE_WORLD_WRITABLE",
        Severity.HIGH,
        "The app uses world-writable SharedPreferences mode.",
        "Use `MODE_PRIVATE` and avoid exposing app preference files to other applications.",
    ),
    (
        "External storage API usage",
        r"getExternalStorageDirectory|getExternalFilesDir|Environment\.getExternalStorage|WRITE_EXTERNAL_STORAGE|READ_EXTERNAL_STORAGE",
        Severity.MEDIUM,
        "The app uses external storage APIs or permissions.",
        "Avoid storing sensitive data on external storage; use scoped storage and encrypted internal storage where possible.",
    ),
    (
        "Plain file output stream",
        r"new\s+FileOutputStream\s*\(|openFileOutput\s*\(",
        Severity.LOW,
        "The app writes files directly and should be reviewed for sensitive plaintext storage.",
        "Encrypt sensitive files with keys protected by Android Keystore and avoid storing unnecessary secrets locally.",
    ),
]


class StorageAnalyzer(Analyzer):
    name = "storage"
    description = "Detects insecure local storage and sensitive plaintext persistence patterns."

    def analyze(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for path in iter_text_files(context):
            try:
                text = read_text_lossy(path)
            except OSError:
                continue
            findings.extend(self._pattern_findings(path, text, seen))
            findings.extend(self._sqlite_sensitive_findings(path, text, seen))
            findings.extend(self._preference_sensitive_findings(path, text, seen))
        return findings[:200]

    def _pattern_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        for title, pattern, severity, description, remediation in STORAGE_PATTERNS:
            for match in re.compile(pattern, re.IGNORECASE).finditer(text):
                line_number = text.count("\n", 0, match.start()) + 1
                key = f"{title}|{path}|{line_number}"
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self.finding(
                        title=title,
                        category=FindingCategory.DATA_STORAGE,
                        severity=severity,
                        description=description,
                        evidence=match.group(0),
                        file_path=str(path),
                        line_number=line_number,
                        code_snippet=line_snippet(text, line_number),
                        risk="Sensitive data stored insecurely can be recovered from device storage, backups, or compromised devices.",
                        remediation=remediation,
                        owasp_mapping=[OWASPMobileTop10.INSECURE_DATA_STORAGE],
                        confidence=Confidence.MEDIUM.value,
                        tags=["storage"],
                    )
                )
        return findings

    def _sqlite_sensitive_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        sqlite_pattern = re.compile(
            r"(?i)(SQLiteDatabase|RoomDatabase|CREATE\s+TABLE|INSERT\s+INTO|rawQuery|execSQL)"
        )
        if not sqlite_pattern.search(text):
            return findings
        for idx, line in enumerate(text.splitlines(), start=1):
            lower = line.lower()
            if not any(word in lower for word in ["password", "token", "secret", "session", "auth"]):
                continue
            key = f"sqlite-sensitive|{path}|{idx}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.finding(
                    title="Sensitive value appears in SQLite storage logic",
                    category=FindingCategory.DATA_STORAGE,
                    severity=Severity.MEDIUM,
                    description="SQLite or Room database code references sensitive-looking fields.",
                    evidence=line.strip()[:300],
                    file_path=str(path),
                    line_number=idx,
                    code_snippet=line_snippet(text, idx),
                    risk="Sensitive database fields may be stored in plaintext if database encryption is not implemented.",
                    remediation="Use SQLCipher or equivalent vetted encryption for sensitive local databases and minimize stored secrets.",
                    owasp_mapping=[OWASPMobileTop10.INSECURE_DATA_STORAGE],
                    confidence=Confidence.MEDIUM.value,
                    tags=["sqlite", "sensitive-data"],
                )
            )
        return findings

    def _preference_sensitive_findings(self, path: Path, text: str, seen: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        if "SharedPreferences" not in text and "getSharedPreferences" not in text:
            return findings
        for idx, line in enumerate(text.splitlines(), start=1):
            if not contains_sensitive_word(line):
                continue
            key = f"prefs-sensitive|{path}|{idx}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.finding(
                    title="Sensitive value referenced in SharedPreferences code",
                    category=FindingCategory.DATA_STORAGE,
                    severity=Severity.MEDIUM,
                    description="SharedPreferences code references a sensitive-looking key or value.",
                    evidence=line.strip()[:300],
                    file_path=str(path),
                    line_number=idx,
                    code_snippet=line_snippet(text, idx),
                    risk="SharedPreferences are commonly stored as XML files and may expose plaintext secrets on compromised or backed-up devices.",
                    remediation="Use EncryptedSharedPreferences for sensitive values and avoid persisting tokens longer than necessary.",
                    owasp_mapping=[OWASPMobileTop10.INSECURE_DATA_STORAGE],
                    confidence=Confidence.MEDIUM.value,
                    tags=["sharedpreferences", "sensitive-data"],
                )
            )
        return findings

