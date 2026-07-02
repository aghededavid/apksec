from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field

from apksec.utils.fs import ensure_dir


class APKSecConfig(BaseModel):
    base_dir: Path = Field(default_factory=lambda: Path.cwd() / ".apksec")
    workspace_dir: Path | None = None
    report_dir: Path | None = None
    upload_dir: Path | None = None
    database_path: Path | None = None
    max_apk_size_mb: int = 2048
    decompiler_timeout_seconds: int = 900
    analyzer_timeout_seconds: int = 300
    parallelism: int = max(2, (os.cpu_count() or 2) // 2)
    enable_yara: bool = True
    enable_semgrep: bool = True
    enable_cache: bool = True
    yara_rules_dir: Path | None = None
    semgrep_rules_dir: Path | None = None
    keep_workspace: bool = True
    ai_provider: str = "local"
    enabled_analyzers: list[str] = Field(default_factory=list)

    @classmethod
    def from_env(cls) -> "APKSecConfig":
        base = Path(os.getenv("APKSEC_BASE_DIR", Path.cwd() / ".apksec"))
        config = cls(
            base_dir=base,
            max_apk_size_mb=int(os.getenv("APKSEC_MAX_APK_SIZE_MB", "2048")),
            decompiler_timeout_seconds=int(os.getenv("APKSEC_DECOMPILER_TIMEOUT", "900")),
            analyzer_timeout_seconds=int(os.getenv("APKSEC_ANALYZER_TIMEOUT", "300")),
            ai_provider=os.getenv("APKSEC_AI_PROVIDER", "local"),
        )
        return config.materialize()

    def materialize(self) -> "APKSecConfig":
        base = ensure_dir(self.base_dir)
        if self.workspace_dir is None:
            self.workspace_dir = base / "workspaces"
        if self.report_dir is None:
            self.report_dir = base / "reports"
        if self.upload_dir is None:
            self.upload_dir = base / "uploads"
        if self.database_path is None:
            self.database_path = base / "apksec.sqlite3"
        ensure_dir(self.workspace_dir)
        ensure_dir(self.report_dir)
        ensure_dir(self.upload_dir)
        ensure_dir(self.database_path.parent)
        if self.yara_rules_dir:
            ensure_dir(self.yara_rules_dir)
        if self.semgrep_rules_dir:
            ensure_dir(self.semgrep_rules_dir)
        return self
