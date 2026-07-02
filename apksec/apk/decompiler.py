from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from apksec.utils.fs import safe_extract_zip


@dataclass
class ToolRun:
    tool: str
    available: bool
    success: bool = False
    command: list[str] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    message: str = ""


@dataclass
class DecompilationResult:
    extracted_dir: Path
    apktool_dir: Path
    jadx_dir: Path
    tool_runs: dict[str, ToolRun] = field(default_factory=dict)
    messages: list[str] = field(default_factory=list)


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def _run_tool(command: list[str], timeout: int) -> tuple[bool, str, str, str]:
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        return (
            completed.returncode == 0,
            completed.stdout[-8000:],
            completed.stderr[-8000:],
            f"exit code {completed.returncode}",
        )
    except subprocess.TimeoutExpired as exc:
        return False, exc.stdout or "", exc.stderr or "", f"timed out after {timeout}s"
    except OSError as exc:
        return False, "", str(exc), str(exc)


class Decompiler:
    def __init__(self, timeout_seconds: int = 900):
        self.timeout_seconds = timeout_seconds

    def decompile(
        self,
        apk_path: Path,
        extracted_dir: Path,
        apktool_dir: Path,
        jadx_dir: Path,
    ) -> DecompilationResult:
        result = DecompilationResult(
            extracted_dir=extracted_dir,
            apktool_dir=apktool_dir,
            jadx_dir=jadx_dir,
        )

        safe_extract_zip(apk_path, extracted_dir)
        result.messages.append("APK archive safely extracted")

        self._run_apktool(apk_path, apktool_dir, result)
        self._run_jadx(apk_path, jadx_dir, result)
        return result

    def _run_apktool(self, apk_path: Path, output_dir: Path, result: DecompilationResult) -> None:
        tool = "apktool"
        if not tool_available(tool):
            run = ToolRun(tool=tool, available=False, message="apktool not found in PATH")
            result.tool_runs[tool] = run
            result.messages.append(run.message)
            return
        command = [tool, "d", "-f", "-o", str(output_dir), str(apk_path)]
        success, stdout, stderr, message = _run_tool(command, self.timeout_seconds)
        result.tool_runs[tool] = ToolRun(
            tool=tool,
            available=True,
            success=success,
            command=command,
            stdout=stdout,
            stderr=stderr,
            message=message,
        )
        result.messages.append(f"apktool {message}")

    def _run_jadx(self, apk_path: Path, output_dir: Path, result: DecompilationResult) -> None:
        tool = "jadx"
        if not tool_available(tool):
            run = ToolRun(tool=tool, available=False, message="jadx not found in PATH")
            result.tool_runs[tool] = run
            result.messages.append(run.message)
            return
        command = [tool, "-d", str(output_dir), str(apk_path)]
        success, stdout, stderr, message = _run_tool(command, self.timeout_seconds)
        result.tool_runs[tool] = ToolRun(
            tool=tool,
            available=True,
            success=success,
            command=command,
            stdout=stdout,
            stderr=stderr,
            message=message,
        )
        result.messages.append(f"jadx {message}")

