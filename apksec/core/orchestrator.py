from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Iterable

from apksec.ai.engine import LocalAIAnalysisEngine
from apksec.apk.certificates import extract_certificate_info
from apksec.apk.decompiler import Decompiler
from apksec.apk.metadata import extract_metadata
from apksec.apk.validator import validate_apk
from apksec.core.config import APKSecConfig
from apksec.core.plugins import AnalyzerRegistry, default_registry
from apksec.core.progress import ProgressCallback, ProgressEvent, noop_progress
from apksec.core.workspace import WorkspaceManager
from apksec.db.repository import ScanRepository
from apksec.models.enums import ReportFormat, ScanStatus
from apksec.models.finding import Finding
from apksec.models.scan import AnalyzerRun, ScanArtifact, ScanContext, ScanResult
from apksec.reporting.generator import ReportGenerator


class APKSecurityScanner:
    def __init__(
        self,
        config: APKSecConfig | None = None,
        registry: AnalyzerRegistry | None = None,
        repository: ScanRepository | None = None,
        ai_engine: LocalAIAnalysisEngine | None = None,
    ):
        self.config = (config or APKSecConfig.from_env()).materialize()
        self.registry = registry or default_registry()
        self.repository = repository or ScanRepository(self.config.database_path)
        self.ai_engine = ai_engine or LocalAIAnalysisEngine()

    def scan(
        self,
        apk_path: Path,
        report_formats: Iterable[ReportFormat] | None = None,
        progress: ProgressCallback = noop_progress,
        scan_id: str | None = None,
    ) -> ScanResult:
        if scan_id:
            result = ScanResult(id=scan_id, apk_path=str(apk_path), status=ScanStatus.RUNNING)
        else:
            result = ScanResult(apk_path=str(apk_path), status=ScanStatus.RUNNING)
        self._progress(progress, result.id, "validate", "Validating APK integrity", 5)
        try:
            validation = validate_apk(Path(apk_path), self.config.max_apk_size_mb)
            result.apk_path = str(validation.path)

            cached = self._cached_result(validation.sha256)
            if cached:
                self._progress(progress, cached.id, "cache", "Reusing cached completed scan", 100)
                return cached

            self._progress(progress, result.id, "workspace", "Preparing isolated workspace", 10)
            workspace = WorkspaceManager(self.config).create(result.id, validation.path)

            self._progress(progress, result.id, "decompile", "Extracting and decompiling APK", 20)
            decompilation = Decompiler(self.config.decompiler_timeout_seconds).decompile(
                workspace.apk_copy,
                workspace.extracted_dir,
                workspace.apktool_dir,
                workspace.jadx_dir,
            )

            self._progress(progress, result.id, "metadata", "Extracting manifest and certificate metadata", 35)
            metadata = extract_metadata(
                apk_path=workspace.apk_copy,
                extracted_dir=workspace.extracted_dir,
                apktool_dir=workspace.apktool_dir,
                sha256=validation.sha256,
                md5=validation.md5,
                size_bytes=validation.size_bytes,
                files_count=validation.files_count,
            )
            metadata.certificates = extract_certificate_info(workspace.apk_copy)
            result.metadata = metadata

            context = ScanContext(
                scan_id=result.id,
                apk_path=workspace.apk_copy,
                workspace_root=workspace.root,
                extracted_dir=workspace.extracted_dir,
                apktool_dir=workspace.apktool_dir,
                jadx_dir=workspace.jadx_dir,
                reports_dir=self.config.report_dir / result.id,
                metadata=metadata,
                config=self.config,
                decompiler_messages=decompilation.messages,
            )

            self._progress(progress, result.id, "analyze", "Running static analyzers", 45)
            findings, analyzer_runs = self._run_analyzers(context)
            result.analyzer_runs.extend(analyzer_runs)
            result.findings = self.ai_engine.enrich_findings(self._deduplicate(findings))

            self._progress(progress, result.id, "ai", "Generating risk summary and remediation priorities", 80)
            result.summary = self.ai_engine.summarize(result.findings, result.metadata)

            self._progress(progress, result.id, "report", "Generating reports", 90)
            formats = list(report_formats or [ReportFormat.HTML, ReportFormat.PDF, ReportFormat.JSON, ReportFormat.MARKDOWN])
            result.complete()
            result.artifacts = ReportGenerator(self.config.report_dir).generate(
                result,
                formats,
                output_dir=self.config.report_dir / result.id,
            )
            if not any(artifact.artifact_type == ReportFormat.JSON.value for artifact in result.artifacts):
                json_path = ReportGenerator(self.config.report_dir).write_json(
                    result,
                    self.config.report_dir / result.id,
                )
                result.artifacts.append(ScanArtifact(artifact_type=ReportFormat.JSON.value, path=str(json_path)))
                ReportGenerator(self.config.report_dir).write_json(result, self.config.report_dir / result.id)
            else:
                ReportGenerator(self.config.report_dir).write_json(result, self.config.report_dir / result.id)
            self.repository.save_scan(result)
            self._progress(progress, result.id, "complete", "Scan completed", 100)
        except Exception as exc:
            result.fail(str(exc))
            self.repository.save_scan(result)
            self._progress(progress, result.id, "failed", str(exc), 100)
        return result

    def _cached_result(self, sha256: str) -> ScanResult | None:
        if not self.config.enable_cache:
            return None
        cached_json = self.repository.latest_json_report_by_sha256(sha256)
        if not cached_json or not cached_json.exists():
            return None
        try:
            return ScanResult.model_validate_json(cached_json.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _run_analyzers(self, context: ScanContext) -> tuple[list[Finding], list[AnalyzerRun]]:
        analyzers = self.registry.enabled(context.config.enabled_analyzers)
        findings: list[Finding] = []
        runs: list[AnalyzerRun] = []
        workers = max(1, min(context.config.parallelism, len(analyzers)))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {}
            for analyzer in analyzers:
                started = time.perf_counter()
                future = executor.submit(analyzer.analyze, context)
                future_map[future] = (analyzer.name, started)
            for future in as_completed(future_map):
                name, started = future_map[future]
                duration = time.perf_counter() - started
                try:
                    analyzer_findings = future.result(timeout=1)
                    findings.extend(analyzer_findings)
                    runs.append(
                        AnalyzerRun(
                            analyzer=name,
                            status="completed",
                            findings_count=len(analyzer_findings),
                            duration_seconds=round(duration, 3),
                        )
                    )
                except Exception as exc:
                    runs.append(
                        AnalyzerRun(
                            analyzer=name,
                            status="failed",
                            findings_count=0,
                            duration_seconds=round(duration, 3),
                            message=str(exc),
                        )
                    )
        return findings, runs

    @staticmethod
    def _deduplicate(findings: list[Finding]) -> list[Finding]:
        deduped: list[Finding] = []
        seen: set[str] = set()
        for finding in findings:
            fingerprint = finding.fingerprint()
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            deduped.append(finding)
        return deduped

    @staticmethod
    def _progress(
        callback: ProgressCallback,
        scan_id: str,
        stage: str,
        message: str,
        percent: int | None = None,
    ) -> None:
        callback(ProgressEvent(scan_id=scan_id, stage=stage, message=message, percent=percent))
