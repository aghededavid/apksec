from __future__ import annotations

import shutil
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.table import Table

from apksec.apk.decompiler import tool_available
from apksec.core.config import APKSecConfig
from apksec.core.orchestrator import APKSecurityScanner
from apksec.core.progress import ProgressEvent
from apksec.models.enums import ScanStatus
from apksec.reporting.generator import parse_report_formats

app = typer.Typer(
    name="apksec",
    help="Defensive static APK security assessment for authorized Android testing.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def scan(
    apk: Annotated[Path, typer.Argument(help="Path to the APK file to assess.")],
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Directory where reports and the SQLite database are written."),
    ] = Path("reports"),
    formats: Annotated[
        list[str],
        typer.Option("--format", "-f", help="Report format: html, pdf, json, markdown."),
    ] = ["html", "pdf", "json", "markdown"],
    analyzer: Annotated[
        list[str],
        typer.Option("--analyzer", "-a", help="Run only the named analyzer. Can be repeated."),
    ] = [],
    yara_rules: Annotated[
        Path | None,
        typer.Option("--yara-rules", help="Directory containing .yar or .yara rules."),
    ] = None,
    semgrep_rules: Annotated[
        Path | None,
        typer.Option("--semgrep-rules", help="Directory containing Semgrep rule YAML files."),
    ] = None,
    no_cache: Annotated[
        bool,
        typer.Option("--no-cache", help="Disable SHA-256 based completed-scan cache reuse."),
    ] = False,
    max_apk_size_mb: Annotated[
        int,
        typer.Option("--max-apk-size-mb", help="Maximum APK size accepted by the scanner."),
    ] = 2048,
) -> None:
    """Run a full static APK security assessment."""

    console.print(
        Panel.fit(
            "Use APKSec only for applications you own or are explicitly authorized to assess.",
            title="Authorized Testing",
            border_style="blue",
        )
    )
    try:
        report_formats = parse_report_formats(formats)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    output = output.expanduser().resolve()
    config = APKSecConfig.from_env()
    config.report_dir = output
    config.database_path = output / "apksec.sqlite3"
    config.max_apk_size_mb = max_apk_size_mb
    config.enabled_analyzers = analyzer
    config.yara_rules_dir = yara_rules.expanduser().resolve() if yara_rules else None
    config.semgrep_rules_dir = semgrep_rules.expanduser().resolve() if semgrep_rules else None
    config.enable_cache = not no_cache
    config.materialize()

    scanner = APKSecurityScanner(config=config)
    latest: dict[str, str] = {"stage": "starting", "message": "Starting scan"}

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task_id = progress.add_task("Preparing scan", total=100)

        def on_progress(event: ProgressEvent) -> None:
            latest["stage"] = event.stage
            latest["message"] = event.message
            completed = event.percent if event.percent is not None else progress.tasks[0].completed
            progress.update(task_id, completed=completed, description=f"{event.stage}: {event.message}")

        result = scanner.scan(apk, report_formats=report_formats, progress=on_progress)

    if result.status == ScanStatus.FAILED:
        console.print(Panel("\n".join(result.errors), title="Scan Failed", border_style="red"))
        raise typer.Exit(code=1)

    _print_summary(result)


@app.command()
def deps() -> None:
    """Check local external tool and Python integration availability."""

    table = Table(title="APKSec Dependency Check")
    table.add_column("Component")
    table.add_column("Status")
    table.add_column("Notes")

    for tool in ["apktool", "jadx", "java", "semgrep"]:
        available = tool_available(tool)
        table.add_row(tool, "available" if available else "missing", shutil.which(tool) or "not in PATH")

    for module in ["androguard", "yara", "cryptography", "reportlab"]:
        try:
            __import__(module)
            table.add_row(module, "available", "Python module import succeeded")
        except Exception:
            table.add_row(module, "missing", "Install optional dependency if needed")

    console.print(table)


@app.command()
def api(
    host: Annotated[str, typer.Option("--host", help="API host bind address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="API port.")] = 8000,
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Directory where API scans, reports, uploads, and DB are written."),
    ] = Path("reports"),
) -> None:
    """Start the optional FastAPI service."""

    import uvicorn

    from apksec.api.main import create_app

    config = APKSecConfig.from_env()
    config.report_dir = output.expanduser().resolve()
    config.database_path = config.report_dir / "apksec.sqlite3"
    config.upload_dir = config.report_dir / "uploads"
    config.materialize()
    uvicorn.run(create_app(config), host=host, port=port)


def _print_summary(result) -> None:
    metadata = result.metadata
    console.print(Panel.fit(result.summary.executive_summary, title="Executive Summary", border_style="green"))

    table = Table(title="Scan Summary")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Scan ID", result.id)
    table.add_row("Package", metadata.package_name or "Unknown")
    table.add_row("App", metadata.app_name or "Unknown")
    table.add_row("Version", f"{metadata.version_name or 'Unknown'} ({metadata.version_code or 'n/a'})")
    table.add_row("SHA-256", metadata.sha256)
    table.add_row("Risk Score", f"{result.summary.risk_score}/100")
    table.add_row("Findings", str(result.summary.total_findings))
    console.print(table)

    severity = Table(title="Findings by Severity")
    severity.add_column("Severity")
    severity.add_column("Count", justify="right")
    for name in ["critical", "high", "medium", "low", "info"]:
        severity.add_row(name, str(result.summary.severity_counts.get(name, 0)))
    console.print(severity)

    reports = Table(title="Generated Reports")
    reports.add_column("Format")
    reports.add_column("Path")
    for artifact in result.artifacts:
        reports.add_row(artifact.artifact_type, artifact.path)
    console.print(reports)

    if result.findings:
        top = Table(title="Top Findings")
        top.add_column("Severity")
        top.add_column("CVSS")
        top.add_column("Title")
        top.add_column("Location")
        for finding in result.findings[:10]:
            top.add_row(
                finding.severity.value,
                f"{finding.cvss_score:.1f}",
                finding.title,
                finding.location,
            )
        console.print(top)
