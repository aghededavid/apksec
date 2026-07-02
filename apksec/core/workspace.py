from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from apksec.core.config import APKSecConfig
from apksec.utils.fs import ensure_dir, is_relative_to


@dataclass(frozen=True)
class ScanWorkspace:
    root: Path
    input_dir: Path
    extracted_dir: Path
    apktool_dir: Path
    jadx_dir: Path
    reports_dir: Path
    apk_copy: Path


class WorkspaceManager:
    def __init__(self, config: APKSecConfig):
        self.config = config.materialize()

    def create(self, scan_id: str, apk_path: Path) -> ScanWorkspace:
        root = ensure_dir((self.config.workspace_dir / scan_id).resolve())
        if not is_relative_to(root, self.config.workspace_dir):
            msg = f"Workspace path escaped configured directory: {root}"
            raise ValueError(msg)

        input_dir = ensure_dir(root / "input")
        extracted_dir = ensure_dir(root / "extracted")
        apktool_dir = ensure_dir(root / "apktool")
        jadx_dir = ensure_dir(root / "jadx")
        reports_dir = ensure_dir(root / "reports")
        apk_copy = input_dir / apk_path.name
        shutil.copy2(apk_path, apk_copy)
        return ScanWorkspace(
            root=root,
            input_dir=input_dir,
            extracted_dir=extracted_dir,
            apktool_dir=apktool_dir,
            jadx_dir=jadx_dir,
            reports_dir=reports_dir,
            apk_copy=apk_copy,
        )

