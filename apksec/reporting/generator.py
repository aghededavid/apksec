from __future__ import annotations

import json
from pathlib import Path
from xml.sax.saxutils import escape

from apksec.models.enums import ReportFormat
from apksec.models.scan import ScanArtifact, ScanResult
from apksec.utils.fs import ensure_dir


HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>APKSec Report - {{ result.metadata.package_name or result.id }}</title>
  <style>
    :root {
      --bg: #f6f8fb;
      --panel: #ffffff;
      --text: #17202a;
      --muted: #637083;
      --line: #d8dee8;
      --critical: #7f1d1d;
      --high: #b42318;
      --medium: #b54708;
      --low: #175cd3;
      --info: #475467;
    }
    body { margin: 0; background: var(--bg); color: var(--text); font-family: Inter, Arial, sans-serif; }
    header { background: #111827; color: white; padding: 28px 36px; }
    main { padding: 28px 36px 48px; }
    h1, h2, h3 { margin: 0 0 12px; }
    .muted { color: var(--muted); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin: 18px 0 24px; }
    .card, .finding { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 16px; }
    .metric { font-size: 28px; font-weight: 700; }
    .finding { margin: 14px 0; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; color: white; font-size: 12px; text-transform: uppercase; }
    .critical { background: var(--critical); }
    .high { background: var(--high); }
    .medium { background: var(--medium); }
    .low { background: var(--low); }
    .info { background: var(--info); }
    pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f2f4f7; border: 1px solid var(--line); border-radius: 6px; padding: 12px; }
    table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); }
    th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
    th { background: #eef2f7; }
  </style>
</head>
<body>
  <header>
    <h1>APKSec Security Assessment Report</h1>
    <p>{{ result.metadata.app_name or result.metadata.package_name or "Android APK" }}</p>
    <p class="muted">Scan ID: {{ result.id }} | SHA-256: {{ result.metadata.sha256 }}</p>
  </header>
  <main>
    <section class="grid">
      <div class="card"><div class="muted">Risk Score</div><div class="metric">{{ result.summary.risk_score }}/100</div></div>
      <div class="card"><div class="muted">Findings</div><div class="metric">{{ result.summary.total_findings }}</div></div>
      <div class="card"><div class="muted">Package</div><strong>{{ result.metadata.package_name or "Unknown" }}</strong></div>
      <div class="card"><div class="muted">Version</div><strong>{{ result.metadata.version_name or result.metadata.version_code or "Unknown" }}</strong></div>
    </section>

    <section class="card">
      <h2>Executive Summary</h2>
      <p>{{ result.summary.executive_summary }}</p>
      {% if result.summary.priority_recommendations %}
      <h3>Priority Remediation</h3>
      <ul>{% for item in result.summary.priority_recommendations %}<li>{{ item }}</li>{% endfor %}</ul>
      {% endif %}
    </section>

    <h2 style="margin-top: 28px;">Application Metadata</h2>
    <table>
      <tr><th>Field</th><th>Value</th></tr>
      <tr><td>Package</td><td>{{ result.metadata.package_name }}</td></tr>
      <tr><td>App Name</td><td>{{ result.metadata.app_name }}</td></tr>
      <tr><td>Version</td><td>{{ result.metadata.version_name }} ({{ result.metadata.version_code }})</td></tr>
      <tr><td>SDK</td><td>min {{ result.metadata.min_sdk }} / target {{ result.metadata.target_sdk }}</td></tr>
      <tr><td>Permissions</td><td>{{ result.metadata.permissions|length }}</td></tr>
      <tr><td>Native Libraries</td><td>{{ result.metadata.native_libraries|length }}</td></tr>
    </table>

    <h2 style="margin-top: 28px;">Findings</h2>
    {% for finding in result.findings %}
      <article class="finding">
        <h3>{{ finding.title }} <span class="badge {{ finding.severity.value }}">{{ finding.severity.value }}</span></h3>
        <p><strong>CVSS:</strong> {{ "%.1f"|format(finding.cvss_score) }} | <strong>Category:</strong> {{ finding.category.value }} | <strong>Confidence:</strong> {{ finding.confidence.value }}</p>
        <p><strong>OWASP:</strong> {{ finding.owasp_mapping | map(attribute="value") | join(", ") }}</p>
        <p>{{ finding.description }}</p>
        <p><strong>Risk:</strong> {{ finding.risk }}</p>
        <p><strong>Remediation:</strong> {{ finding.remediation }}</p>
        <p><strong>Location:</strong> {{ finding.location }}</p>
        {% if finding.evidence %}<p><strong>Evidence:</strong> <code>{{ finding.evidence }}</code></p>{% endif %}
        {% if finding.code_snippet %}<pre>{{ finding.code_snippet }}</pre>{% endif %}
      </article>
    {% else %}
      <p>No findings were generated.</p>
    {% endfor %}
  </main>
</body>
</html>
"""


class ReportGenerator:
    def __init__(self, output_dir: Path):
        self.output_dir = ensure_dir(output_dir)

    def generate(
        self,
        result: ScanResult,
        formats: list[ReportFormat],
        output_dir: Path | None = None,
    ) -> list[ScanArtifact]:
        target = ensure_dir(output_dir or self.output_dir / result.id)
        artifacts: list[ScanArtifact] = []
        for fmt in formats:
            if fmt == ReportFormat.JSON:
                path = self.write_json(result, target)
            elif fmt == ReportFormat.MARKDOWN:
                path = self.write_markdown(result, target)
            elif fmt == ReportFormat.HTML:
                path = self.write_html(result, target)
            elif fmt == ReportFormat.PDF:
                path = self.write_pdf(result, target)
            else:
                continue
            artifacts.append(ScanArtifact(artifact_type=fmt.value, path=str(path)))
        return artifacts

    def write_json(self, result: ScanResult, output_dir: Path) -> Path:
        path = output_dir / "report.json"
        path.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        return path

    def write_markdown(self, result: ScanResult, output_dir: Path) -> Path:
        path = output_dir / "report.md"
        lines = [
            "# APKSec Security Assessment Report",
            "",
            f"**Scan ID:** `{result.id}`",
            f"**Package:** `{result.metadata.package_name or 'Unknown'}`",
            f"**SHA-256:** `{result.metadata.sha256}`",
            f"**Risk Score:** `{result.summary.risk_score}/100`",
            "",
            "## Executive Summary",
            "",
            result.summary.executive_summary,
            "",
            "## Priority Remediation",
            "",
        ]
        if result.summary.priority_recommendations:
            lines.extend(f"- {item}" for item in result.summary.priority_recommendations)
        else:
            lines.append("- No priority recommendations generated.")
        lines.extend(["", "## Findings", ""])
        if not result.findings:
            lines.append("No findings were generated.")
        for finding in result.findings:
            lines.extend(
                [
                    f"### {finding.title}",
                    "",
                    f"- **Severity:** {finding.severity.value}",
                    f"- **CVSS:** {finding.cvss_score:.1f} `{finding.cvss_vector}`",
                    f"- **Category:** {finding.category.value}",
                    f"- **Confidence:** {finding.confidence.value}",
                    f"- **OWASP:** {', '.join(item.value for item in finding.owasp_mapping) or 'N/A'}",
                    f"- **Location:** `{finding.location}`",
                    "",
                    finding.description,
                    "",
                    f"**Risk:** {finding.risk}",
                    "",
                    f"**Remediation:** {finding.remediation}",
                    "",
                ]
            )
            if finding.evidence:
                lines.extend(["**Evidence:**", "", f"`{finding.evidence}`", ""])
            if finding.code_snippet:
                lines.extend(["```text", finding.code_snippet, "```", ""])
        path.write_text("\n".join(lines), encoding="utf-8")
        return path

    def write_html(self, result: ScanResult, output_dir: Path) -> Path:
        try:
            from jinja2 import Environment, select_autoescape
        except ImportError as exc:
            raise RuntimeError("HTML reporting requires the `jinja2` package") from exc

        path = output_dir / "report.html"
        env = Environment(autoescape=select_autoescape(["html", "xml"]))
        template = env.from_string(HTML_TEMPLATE)
        path.write_text(template.render(result=result), encoding="utf-8")
        return path

    def write_pdf(self, result: ScanResult, output_dir: Path) -> Path:
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.lib.units import cm
            from reportlab.platypus import (
                PageBreak,
                Paragraph,
                SimpleDocTemplate,
                Spacer,
                Table,
                TableStyle,
            )
        except ImportError as exc:
            raise RuntimeError("PDF reporting requires the `reportlab` package") from exc

        path = output_dir / "report.pdf"
        styles = getSampleStyleSheet()
        doc = SimpleDocTemplate(
            str(path),
            pagesize=A4,
            rightMargin=1.5 * cm,
            leftMargin=1.5 * cm,
            topMargin=1.5 * cm,
            bottomMargin=1.5 * cm,
        )
        story = [
            Paragraph("APKSec Security Assessment Report", styles["Title"]),
            Paragraph(f"Scan ID: {escape(result.id)}", styles["Normal"]),
            Paragraph(f"Package: {escape(result.metadata.package_name or 'Unknown')}", styles["Normal"]),
            Paragraph(f"SHA-256: {escape(result.metadata.sha256)}", styles["Normal"]),
            Spacer(1, 0.4 * cm),
        ]
        summary_table = Table(
            [
                ["Risk Score", "Findings", "Critical", "High", "Medium"],
                [
                    f"{result.summary.risk_score}/100",
                    str(result.summary.total_findings),
                    str(result.summary.severity_counts.get("critical", 0)),
                    str(result.summary.severity_counts.get("high", 0)),
                    str(result.summary.severity_counts.get("medium", 0)),
                ],
            ],
            hAlign="LEFT",
        )
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.extend(
            [
                summary_table,
                Spacer(1, 0.4 * cm),
                Paragraph("Executive Summary", styles["Heading2"]),
                Paragraph(escape(result.summary.executive_summary), styles["BodyText"]),
                Spacer(1, 0.3 * cm),
                Paragraph("Priority Remediation", styles["Heading2"]),
            ]
        )
        for item in result.summary.priority_recommendations or ["No priority recommendations generated."]:
            story.append(Paragraph(f"- {escape(item)}", styles["BodyText"]))
        story.append(PageBreak())
        story.append(Paragraph("Findings", styles["Heading1"]))
        if not result.findings:
            story.append(Paragraph("No findings were generated.", styles["BodyText"]))
        for finding in result.findings:
            story.extend(
                [
                    Paragraph(escape(f"{finding.title} [{finding.severity.value}]"), styles["Heading2"]),
                    Paragraph(
                        escape(
                            f"CVSS {finding.cvss_score:.1f} | {finding.category.value} | "
                            f"Confidence {finding.confidence.value}"
                        ),
                        styles["Normal"],
                    ),
                    Paragraph(escape(f"OWASP: {', '.join(item.value for item in finding.owasp_mapping) or 'N/A'}"), styles["Normal"]),
                    Paragraph(escape(f"Location: {finding.location}"), styles["Normal"]),
                    Spacer(1, 0.2 * cm),
                    Paragraph(escape(finding.description), styles["BodyText"]),
                    Paragraph(escape(f"Risk: {finding.risk}"), styles["BodyText"]),
                    Paragraph(escape(f"Remediation: {finding.remediation}"), styles["BodyText"]),
                ]
            )
            if finding.evidence:
                story.append(Paragraph(escape(f"Evidence: {finding.evidence}"), styles["Code"]))
            story.append(Spacer(1, 0.4 * cm))
        doc.build(story)
        return path


def parse_report_formats(values: list[str]) -> list[ReportFormat]:
    formats: list[ReportFormat] = []
    for value in values:
        normalized = value.lower()
        if normalized == "md":
            normalized = "markdown"
        formats.append(ReportFormat(normalized))
    return formats
