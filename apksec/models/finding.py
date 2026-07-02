from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

from apksec.models.enums import Confidence, FindingCategory, OWASPMobileTop10, Severity


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    analyzer: str
    title: str
    category: FindingCategory
    severity: Severity
    cvss_score: float = 0.0
    cvss_vector: str = ""
    evidence: str = ""
    file_path: str = ""
    line_number: int | None = None
    code_snippet: str = ""
    description: str = ""
    risk: str = ""
    remediation: str = ""
    owasp_mapping: list[OWASPMobileTop10] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("cvss_score")
    @classmethod
    def validate_cvss(cls, value: float) -> float:
        return max(0.0, min(10.0, round(value, 1)))

    @property
    def location(self) -> str:
        if self.file_path and self.line_number:
            return f"{self.file_path}:{self.line_number}"
        return self.file_path or "N/A"

    def fingerprint(self) -> str:
        return "|".join(
            [
                self.analyzer,
                self.title,
                self.category.value,
                self.file_path,
                str(self.line_number or ""),
                self.evidence[:160],
            ]
        )

