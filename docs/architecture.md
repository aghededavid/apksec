# APKSec Security Assessment Tool Architecture

APKSec is a defensive static-analysis platform for Android APK security assessments. It is intended for authorized testing engagements, secure SDLC reviews, third-party mobile app risk assessment, and internal developer security feedback.

## System Architecture Diagram

```mermaid
flowchart TB
    U["Security researcher / developer"] --> CLI["Rich Typer CLI"]
    U --> API["FastAPI service"]
    CLI --> ORCH["Scan orchestrator"]
    API --> ORCH
    ORCH --> JOBS["Job tracker and progress events"]
    ORCH --> APK["APK processor"]
    APK --> VAL["Integrity validation"]
    APK --> META["Metadata extraction"]
    APK --> DEC["Decompilation manager"]
    DEC --> APKTOOL["APKTool"]
    DEC --> JADX["JADX"]
    DEC --> ANDRO["Androguard"]
    APK --> WORK["Isolated scan workspace"]
    ORCH --> RULES["Rule registry"]
    RULES --> MAN["Manifest analyzer"]
    RULES --> SEC["Secrets analyzer"]
    RULES --> NET["Network analyzer"]
    RULES --> STORE["Storage analyzer"]
    RULES --> CRYPTO["Cryptography analyzer"]
    RULES --> CODE["Code security analyzer"]
    RULES --> CERT["Certificate analyzer"]
    RULES --> NATIVE["Native library analyzer"]
    RULES --> EXT["YARA / Semgrep adapters"]
    MAN --> FIND["Normalized findings"]
    SEC --> FIND
    NET --> FIND
    STORE --> FIND
    CRYPTO --> FIND
    CODE --> FIND
    CERT --> FIND
    NATIVE --> FIND
    EXT --> FIND
    FIND --> AI["Local AI analysis engine"]
    AI --> ENRICH["Risk, CVSS, prioritization, executive summary"]
    ENRICH --> DB["SQLite database"]
    ENRICH --> REP["Report generator"]
    REP --> HTML["HTML"]
    REP --> PDF["PDF"]
    REP --> JSON["JSON"]
    REP --> MD["Markdown"]
```

## Module Breakdown

| Module | Responsibility |
| --- | --- |
| `apksec.cli` | Terminal user interface, scan commands, progress rendering, report export commands. |
| `apksec.api` | FastAPI application for upload-based scans, scan status, finding retrieval, and report downloads. |
| `apksec.core` | Configuration, scan orchestration, plugin registry, progress events, and workspace lifecycle. |
| `apksec.apk` | APK validation, secure ZIP extraction, metadata extraction, certificate parsing, decompiler execution. |
| `apksec.analysis` | Static analyzers for manifest, secrets, network security, storage, cryptography, code security, native libraries, YARA, and Semgrep. |
| `apksec.ai` | Local deterministic AI-style risk analysis, CVSS calculation, executive summaries, remediation prioritization. |
| `apksec.db` | SQLite persistence for scans, findings, artifacts, and analyzer telemetry. |
| `apksec.models` | Pydantic models shared by CLI, API, analyzers, reporting, and persistence. |
| `apksec.reporting` | HTML, PDF, JSON, and Markdown report generation. |
| `apksec.rules` | Built-in regex, manifest, crypto, network, and code pattern rules. |
| `apksec.integrations` | Optional MobSF, YARA, Semgrep, APKTool, JADX, and Androguard adapters. |

## Database Schema

```mermaid
erDiagram
    scans ||--o{ findings : contains
    scans ||--o{ artifacts : produces
    scans ||--o{ analyzer_runs : records

    scans {
        text id PK
        text apk_path
        text apk_sha256
        text package_name
        text app_name
        text version_name
        integer version_code
        text min_sdk
        text target_sdk
        text status
        text started_at
        text completed_at
        text summary_json
    }

    findings {
        text id PK
        text scan_id FK
        text title
        text category
        text severity
        real cvss_score
        text cvss_vector
        text owasp_mapping
        text file_path
        integer line_number
        text evidence
        text code_snippet
        text description
        text risk
        text remediation
        text references_json
        text confidence
        text created_at
    }

    artifacts {
        text id PK
        text scan_id FK
        text artifact_type
        text path
        text created_at
    }

    analyzer_runs {
        text id PK
        text scan_id FK
        text analyzer
        text status
        integer findings_count
        real duration_seconds
        text message
        text created_at
    }
```

## Directory Structure

```text
.
|-- apksec/
|   |-- analysis/
|   |-- ai/
|   |-- api/
|   |-- apk/
|   |-- core/
|   |-- db/
|   |-- integrations/
|   |-- models/
|   |-- reporting/
|   |-- rules/
|   `-- utils/
|-- docs/
|   `-- architecture.md
|-- static/
|-- templates/
|-- tests/
|-- pyproject.toml
|-- requirements.txt
|-- README.md
`-- .gitignore
```

## Technology Stack Justification

| Technology | Reason |
| --- | --- |
| Python 3.12+ | Strong ecosystem for security automation, static analysis orchestration, APIs, and reporting. |
| Typer + Rich | Modern, ergonomic terminal UX with progress, tables, panels, and readable command help. |
| FastAPI | Async-friendly API for optional upload workflows, dashboard integration, and CI/CD use. |
| SQLite | Portable local persistence that works well on Kali and in isolated engagement environments. |
| APKTool | Industry-standard Android resource and manifest decoding. |
| JADX | Industry-standard Java/Kotlin decompilation for source-level review. |
| Androguard | Python-native APK parsing and metadata fallback when external tools are unavailable. |
| YARA | Mature pattern matching for binary and text artifact detection. |
| Semgrep | Flexible static code analysis rules for Java/Kotlin/Smali patterns. |
| ReportLab + Jinja2 | Dependency-light PDF generation and professional HTML rendering. |
| Pydantic | Typed validation boundary for findings, scan metadata, and API responses. |

## Threat Model

### Assets

| Asset | Security goal |
| --- | --- |
| Submitted APKs | Prevent unintended execution, path traversal, or leakage. |
| Decompressed artifacts | Keep isolated per scan and avoid unsafe overwrite behavior. |
| Findings and reports | Preserve confidentiality and integrity. |
| API upload service | Prevent arbitrary file writes, oversized payload abuse, and report path traversal. |
| External tool execution | Avoid shell injection and bounded execution risk. |

### Trust Boundaries

| Boundary | Controls |
| --- | --- |
| User input to scanner | APK extension and ZIP signature validation, size checks, canonical paths. |
| APK archive to workspace | Safe extraction, destination containment checks, no execution of APK code. |
| Scanner to external tools | `subprocess` argument arrays, no shell expansion, timeouts, captured output. |
| API upload to storage | Generated filenames, configured upload directory, MIME-insensitive validation. |
| Report download | Artifact registry lookup by scan ID, no direct arbitrary path input. |

### Key Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Malicious ZIP paths inside APK | Validate every archive member before extraction. |
| Decompiler hangs on large APKs | Timeouts, progress reporting, partial analysis fallback. |
| Secret leakage to external AI services | Default local AI engine; optional external providers must be explicitly configured. |
| False positives overwhelming users | Confidence scoring, evidence snippets, category deduplication, severity normalization. |
| Tool absence on Kali host | Graceful degradation and clear dependency diagnostics. |
| Sensitive reports left world-readable | Configurable output path and restrictive file creation where the OS allows it. |

## Development Roadmap

1. Foundations
   - Project packaging, typed models, configuration, logging, workspace handling.
   - APK validation, hashing, metadata extraction, safe ZIP inspection.
2. Static analysis core
   - Manifest, secrets, network, storage, crypto, code security, native libraries, and certificates.
   - Rule registry with modular analyzer plugins.
3. AI enrichment
   - Local risk explanation engine, CVSS estimation, OWASP mapping, remediation prioritization.
4. Reporting and persistence
   - SQLite storage plus HTML, PDF, JSON, and Markdown reports.
5. Interfaces
   - Rich terminal workflow first.
   - FastAPI upload/status/report endpoints.
6. External integrations
   - APKTool, JADX, Androguard fallback, YARA, Semgrep, and optional MobSF client.
7. Scale and quality
   - Parallel analyzer execution, caching, large APK test cases, rule tuning, CI tests.

