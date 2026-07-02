from __future__ import annotations

import zipfile
from dataclasses import dataclass
from pathlib import Path

from apksec.utils.hash import file_hash


class APKValidationError(ValueError):
    """Raised when an APK fails integrity or safety validation."""


@dataclass(frozen=True)
class APKValidationResult:
    path: Path
    size_bytes: int
    sha256: str
    md5: str
    files_count: int


def validate_apk(path: Path, max_size_mb: int = 2048) -> APKValidationResult:
    apk_path = path.expanduser().resolve()
    if not apk_path.exists():
        raise APKValidationError(f"APK does not exist: {apk_path}")
    if not apk_path.is_file():
        raise APKValidationError(f"APK path is not a file: {apk_path}")
    if apk_path.suffix.lower() != ".apk":
        raise APKValidationError("Input file must use the .apk extension")

    size_bytes = apk_path.stat().st_size
    if size_bytes <= 0:
        raise APKValidationError("APK file is empty")
    max_size = max_size_mb * 1024 * 1024
    if size_bytes > max_size:
        raise APKValidationError(f"APK is larger than configured limit: {max_size_mb} MB")
    if not zipfile.is_zipfile(apk_path):
        raise APKValidationError("APK is not a valid ZIP archive")

    with zipfile.ZipFile(apk_path) as archive:
        names = set(archive.namelist())
        if "AndroidManifest.xml" not in names:
            raise APKValidationError("APK does not contain AndroidManifest.xml")
        files_count = len(names)

    return APKValidationResult(
        path=apk_path,
        size_bytes=size_bytes,
        sha256=file_hash(apk_path, "sha256"),
        md5=file_hash(apk_path, "md5"),
        files_count=files_count,
    )

