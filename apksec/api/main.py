from __future__ import annotations

import shutil
from pathlib import Path
from uuid import uuid4

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

from apksec.core.config import APKSecConfig
from apksec.core.orchestrator import APKSecurityScanner
from apksec.db.repository import ScanRepository
from apksec.models.enums import ReportFormat, ScanStatus
from apksec.utils.fs import ensure_dir, is_relative_to


class ScanAccepted(BaseModel):
    scan_id: str
    status: str
    message: str


def create_app(config: APKSecConfig | None = None) -> FastAPI:
    app_config = (config or APKSecConfig.from_env()).materialize()
    repository = ScanRepository(app_config.database_path)
    jobs: dict[str, dict[str, str]] = {}
    app = FastAPI(
        title="APKSec API",
        version="0.1.0",
        description="Defensive static APK security assessment API for authorized testing.",
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/scans", response_model=ScanAccepted)
    async def create_scan(background_tasks: BackgroundTasks, file: UploadFile = File(...)) -> ScanAccepted:
        if not file.filename or not file.filename.lower().endswith(".apk"):
            raise HTTPException(status_code=400, detail="Upload must be an APK file")
        upload_id = str(uuid4())
        upload_path = ensure_dir(app_config.upload_dir) / f"{upload_id}.apk"
        with upload_path.open("wb") as handle:
            shutil.copyfileobj(file.file, handle)
        jobs[upload_id] = {"status": ScanStatus.PENDING.value, "message": "queued"}
        background_tasks.add_task(_run_background_scan, upload_id, upload_path, app_config, jobs)
        return ScanAccepted(scan_id=upload_id, status="queued", message="Scan accepted")

    @app.get("/scans")
    def list_scans(limit: int = 100) -> list[dict]:
        return repository.list_scans(limit=limit)

    @app.get("/scans/{scan_id}")
    def get_scan(scan_id: str) -> dict:
        scan = repository.get_scan_summary(scan_id)
        if scan:
            return scan
        if scan_id in jobs:
            return {"id": scan_id, **jobs[scan_id]}
        raise HTTPException(status_code=404, detail="Scan not found")

    @app.get("/reports/{scan_id}/{format_name}")
    def get_report(scan_id: str, format_name: str) -> FileResponse:
        normalized = "markdown" if format_name == "md" else format_name
        try:
            report_format = ReportFormat(normalized)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Unsupported report format") from exc
        path = repository.artifact_path(scan_id, report_format.value)
        if not path or not path.exists():
            raise HTTPException(status_code=404, detail="Report not found")
        resolved = path.resolve()
        if not is_relative_to(resolved, app_config.report_dir.resolve()):
            raise HTTPException(status_code=403, detail="Report path is outside configured report directory")
        return FileResponse(resolved, filename=resolved.name)

    return app


def _run_background_scan(
    scan_id: str,
    upload_path: Path,
    config: APKSecConfig,
    jobs: dict[str, dict[str, str]],
) -> None:
    jobs[scan_id] = {"status": ScanStatus.RUNNING.value, "message": "running"}
    scanner = APKSecurityScanner(config=config)
    result = scanner.scan(
        upload_path,
        report_formats=[ReportFormat.HTML, ReportFormat.PDF, ReportFormat.JSON, ReportFormat.MARKDOWN],
        scan_id=scan_id,
    )
    jobs[scan_id] = {
        "status": result.status.value,
        "message": "completed" if result.status == ScanStatus.COMPLETED else "; ".join(result.errors),
    }


app = create_app()
