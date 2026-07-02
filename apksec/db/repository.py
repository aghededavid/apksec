from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from apksec.models.scan import AnalyzerRun, ScanArtifact, ScanResult
from apksec.utils.fs import ensure_dir


class ScanRepository:
    def __init__(self, database_path: Path):
        self.database_path = database_path
        ensure_dir(database_path.parent)
        self._init_schema()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _init_schema(self) -> None:
        with self.connect() as db:
            db.executescript(
                """
                create table if not exists scans (
                    id text primary key,
                    apk_path text not null,
                    apk_sha256 text,
                    package_name text,
                    app_name text,
                    version_name text,
                    version_code text,
                    min_sdk text,
                    target_sdk text,
                    status text,
                    started_at text,
                    completed_at text,
                    summary_json text
                );

                create table if not exists findings (
                    id text primary key,
                    scan_id text not null,
                    title text,
                    category text,
                    severity text,
                    cvss_score real,
                    cvss_vector text,
                    owasp_mapping text,
                    file_path text,
                    line_number integer,
                    evidence text,
                    code_snippet text,
                    description text,
                    risk text,
                    remediation text,
                    references_json text,
                    confidence text,
                    created_at text,
                    foreign key(scan_id) references scans(id)
                );

                create table if not exists artifacts (
                    id integer primary key autoincrement,
                    scan_id text not null,
                    artifact_type text,
                    path text,
                    created_at text,
                    foreign key(scan_id) references scans(id)
                );

                create table if not exists analyzer_runs (
                    id integer primary key autoincrement,
                    scan_id text not null,
                    analyzer text,
                    status text,
                    findings_count integer,
                    duration_seconds real,
                    message text,
                    created_at text,
                    foreign key(scan_id) references scans(id)
                );
                """
            )

    def save_scan(self, result: ScanResult) -> None:
        metadata = result.metadata
        with self.connect() as db:
            db.execute("delete from findings where scan_id = ?", (result.id,))
            db.execute("delete from artifacts where scan_id = ?", (result.id,))
            db.execute("delete from analyzer_runs where scan_id = ?", (result.id,))
            db.execute(
                """
                insert or replace into scans (
                    id, apk_path, apk_sha256, package_name, app_name, version_name,
                    version_code, min_sdk, target_sdk, status, started_at, completed_at, summary_json
                ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.id,
                    result.apk_path,
                    metadata.sha256,
                    metadata.package_name,
                    metadata.app_name,
                    metadata.version_name,
                    metadata.version_code,
                    metadata.min_sdk,
                    metadata.target_sdk,
                    result.status.value,
                    result.started_at.isoformat(),
                    result.completed_at.isoformat() if result.completed_at else None,
                    result.summary.model_dump_json(),
                ),
            )
            for finding in result.findings:
                db.execute(
                    """
                    insert into findings (
                        id, scan_id, title, category, severity, cvss_score, cvss_vector,
                        owasp_mapping, file_path, line_number, evidence, code_snippet,
                        description, risk, remediation, references_json, confidence, created_at
                    ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding.id,
                        result.id,
                        finding.title,
                        finding.category.value,
                        finding.severity.value,
                        finding.cvss_score,
                        finding.cvss_vector,
                        json.dumps([item.value for item in finding.owasp_mapping]),
                        finding.file_path,
                        finding.line_number,
                        finding.evidence,
                        finding.code_snippet,
                        finding.description,
                        finding.risk,
                        finding.remediation,
                        json.dumps(finding.references),
                        finding.confidence.value,
                        finding.created_at.isoformat(),
                    ),
                )
            self._save_artifacts(db, result)
            self._save_analyzer_runs(db, result)

    def list_scans(self, limit: int = 100) -> list[dict]:
        with self.connect() as db:
            rows = db.execute(
                "select * from scans order by started_at desc limit ?",
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_scan_summary(self, scan_id: str) -> dict | None:
        with self.connect() as db:
            row = db.execute("select * from scans where id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            findings = db.execute(
                "select * from findings where scan_id = ? order by cvss_score desc",
                (scan_id,),
            ).fetchall()
            artifacts = db.execute(
                "select * from artifacts where scan_id = ?",
                (scan_id,),
            ).fetchall()
            data = dict(row)
            data["summary"] = json.loads(data.pop("summary_json") or "{}")
            data["findings"] = [dict(item) for item in findings]
            data["artifacts"] = [dict(item) for item in artifacts]
            return data

    def artifact_path(self, scan_id: str, artifact_type: str) -> Path | None:
        with self.connect() as db:
            row = db.execute(
                "select path from artifacts where scan_id = ? and artifact_type = ? order by created_at desc limit 1",
                (scan_id, artifact_type),
            ).fetchone()
            if not row:
                return None
            return Path(row["path"])

    def latest_json_report_by_sha256(self, sha256: str) -> Path | None:
        with self.connect() as db:
            row = db.execute(
                """
                select artifacts.path
                from scans
                join artifacts on artifacts.scan_id = scans.id
                where scans.apk_sha256 = ?
                  and scans.status = 'completed'
                  and artifacts.artifact_type = 'json'
                order by scans.completed_at desc
                limit 1
                """,
                (sha256,),
            ).fetchone()
            if not row:
                return None
            return Path(row["path"])

    @staticmethod
    def _save_artifacts(db: sqlite3.Connection, result: ScanResult) -> None:
        for artifact in result.artifacts:
            db.execute(
                "insert into artifacts (scan_id, artifact_type, path, created_at) values (?, ?, ?, ?)",
                (result.id, artifact.artifact_type, artifact.path, artifact.created_at.isoformat()),
            )

    @staticmethod
    def _save_analyzer_runs(db: sqlite3.Connection, result: ScanResult) -> None:
        for run in result.analyzer_runs:
            db.execute(
                """
                insert into analyzer_runs (
                    scan_id, analyzer, status, findings_count, duration_seconds, message, created_at
                ) values (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.id,
                    run.analyzer,
                    run.status,
                    run.findings_count,
                    run.duration_seconds,
                    run.message,
                    run.created_at.isoformat(),
                ),
            )
