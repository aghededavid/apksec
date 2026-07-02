from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from apksec.models.enums import ScanStatus
from apksec.models.finding import Finding


class ComponentInfo(BaseModel):
    component_type: str
    name: str
    exported: bool | None = None
    permission: str | None = None
    intent_filters: int = 0
    file_path: str = ""


class CertificateInfo(BaseModel):
    file_name: str
    subject: str = ""
    issuer: str = ""
    serial_number: str = ""
    not_before: str = ""
    not_after: str = ""
    signature_algorithm: str = ""
    sha256: str = ""
    warnings: list[str] = Field(default_factory=list)


class APKMetadata(BaseModel):
    package_name: str = ""
    app_name: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: str = ""
    target_sdk: str = ""
    compile_sdk: str = ""
    debuggable: bool | None = None
    allow_backup: bool | None = None
    uses_cleartext_traffic: bool | None = None
    network_security_config: str = ""
    permissions: list[str] = Field(default_factory=list)
    custom_permissions: list[str] = Field(default_factory=list)
    components: list[ComponentInfo] = Field(default_factory=list)
    certificates: list[CertificateInfo] = Field(default_factory=list)
    native_libraries: list[str] = Field(default_factory=list)
    files_count: int = 0
    size_bytes: int = 0
    sha256: str = ""
    md5: str = ""


class AnalyzerRun(BaseModel):
    analyzer: str
    status: str
    findings_count: int = 0
    duration_seconds: float = 0.0
    message: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ScanSummary(BaseModel):
    total_findings: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    category_counts: dict[str, int] = Field(default_factory=dict)
    risk_score: int = 0
    executive_summary: str = ""
    priority_recommendations: list[str] = Field(default_factory=list)


class ScanArtifact(BaseModel):
    artifact_type: str
    path: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ScanResult(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    apk_path: str
    status: ScanStatus = ScanStatus.PENDING
    metadata: APKMetadata = Field(default_factory=APKMetadata)
    findings: list[Finding] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    analyzer_runs: list[AnalyzerRun] = Field(default_factory=list)
    artifacts: list[ScanArtifact] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    errors: list[str] = Field(default_factory=list)

    def complete(self) -> None:
        self.status = ScanStatus.COMPLETED
        self.completed_at = datetime.now(UTC)

    def fail(self, message: str) -> None:
        self.status = ScanStatus.FAILED
        self.errors.append(message)
        self.completed_at = datetime.now(UTC)


class ScanContext(BaseModel):
    scan_id: str
    apk_path: Path
    workspace_root: Path
    extracted_dir: Path
    apktool_dir: Path
    jadx_dir: Path
    reports_dir: Path
    metadata: APKMetadata
    config: Any
    decompiler_messages: list[str] = Field(default_factory=list)

    model_config = {"arbitrary_types_allowed": True}

