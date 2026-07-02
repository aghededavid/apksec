from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path


TEXT_SUFFIXES = {
    ".java",
    ".kt",
    ".kts",
    ".xml",
    ".json",
    ".properties",
    ".gradle",
    ".txt",
    ".yml",
    ".yaml",
    ".html",
    ".js",
    ".ts",
    ".smali",
    ".cfg",
    ".conf",
    ".ini",
    ".sql",
}


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def set_owner_only_permissions(path: Path) -> None:
    if os.name != "nt":
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def is_relative_to(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def safe_join(root: Path, *parts: str) -> Path:
    candidate = root.joinpath(*parts).resolve()
    if not is_relative_to(candidate, root.resolve()):
        msg = f"Unsafe path escapes workspace: {candidate}"
        raise ValueError(msg)
    return candidate


def safe_extract_zip(archive_path: Path, destination: Path, max_members: int = 100_000) -> None:
    destination = ensure_dir(destination).resolve()
    with zipfile.ZipFile(archive_path) as archive:
        members = archive.infolist()
        if len(members) > max_members:
            msg = f"Archive contains too many files: {len(members)}"
            raise ValueError(msg)
        for member in members:
            target = (destination / member.filename).resolve()
            if not is_relative_to(target, destination):
                msg = f"Unsafe archive member path: {member.filename}"
                raise ValueError(msg)
        archive.extractall(destination)


def iter_files(
    roots: list[Path],
    suffixes: set[str] | None = None,
    max_size_bytes: int = 2 * 1024 * 1024,
) -> list[Path]:
    results: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            resolved = path.resolve()
            if resolved in seen:
                continue
            if suffixes and path.suffix.lower() not in suffixes:
                continue
            try:
                if path.stat().st_size > max_size_bytes:
                    continue
            except OSError:
                continue
            seen.add(resolved)
            results.append(path)
    return results


def read_text_lossy(path: Path, max_bytes: int = 2 * 1024 * 1024) -> str:
    data = path.read_bytes()[:max_bytes]
    return data.decode("utf-8", errors="ignore")


def line_snippet(text: str, line_number: int, radius: int = 2) -> str:
    lines = text.splitlines()
    if not lines or line_number < 1:
        return ""
    start = max(0, line_number - radius - 1)
    end = min(len(lines), line_number + radius)
    return "\n".join(f"{idx + 1}: {lines[idx]}" for idx in range(start, end))

