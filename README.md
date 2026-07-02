# APKSec

APKSec is a professional defensive static-analysis tool for Android APK security assessment on Kali Linux. It helps authorized security researchers, penetration testers, developers, and organizations identify insecure Android configurations, exposed secrets, weak cryptography, insecure communication, risky storage patterns, and OWASP Mobile Top 10 issues.

APKSec does not execute APK code. It validates the APK, extracts metadata, decompiles with available local tools, runs modular analyzers, enriches findings with local AI-style risk analysis, stores results in SQLite, and exports HTML, PDF, JSON, and Markdown reports.

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[android,rules]"

apksec deps
apksec scan /path/to/app.apk --output reports
```

On Kali, install external Android tooling for best results:

```bash
sudo apt update
sudo apt install apktool jadx default-jdk semgrep
```

YARA is optional. If `yara-python` or external tools are unavailable, APKSec continues with the analyzers that can run locally.

## CLI

```bash
apksec scan ./target.apk --format html --format pdf --format json --format markdown
apksec scan ./target.apk --yara-rules rules/yara --semgrep-rules rules/semgrep
apksec scan ./target.apk --no-cache
apksec deps
apksec api --host 127.0.0.1 --port 8000
```

## API

Start the API:

```bash
apksec api --host 127.0.0.1 --port 8000
```

Useful endpoints:

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/health` | Service health. |
| `POST` | `/scans` | Upload and scan an APK in the background. |
| `GET` | `/scans` | List known scans. |
| `GET` | `/scans/{scan_id}` | Retrieve scan details. |
| `GET` | `/reports/{scan_id}/{format}` | Download `html`, `pdf`, `json`, or `markdown` report. |

## Defensive Use Only

Use APKSec only on applications you own or are explicitly authorized to assess. The tool is designed for vulnerability discovery, secure engineering, compliance review, and remediation planning.

## Documentation

See [docs/architecture.md](docs/architecture.md) for the system architecture, module breakdown, database schema, directory structure, technology justification, threat model, and roadmap.
