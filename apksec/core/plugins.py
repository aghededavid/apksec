from __future__ import annotations

from apksec.analysis.base import Analyzer
from apksec.analysis.certificates import CertificateAnalyzer
from apksec.analysis.code_security import CodeSecurityAnalyzer
from apksec.analysis.crypto import CryptoAnalyzer
from apksec.analysis.manifest import ManifestAnalyzer
from apksec.analysis.native import NativeLibraryAnalyzer
from apksec.analysis.network import NetworkAnalyzer
from apksec.analysis.secrets import SecretsAnalyzer
from apksec.analysis.storage import StorageAnalyzer
from apksec.integrations.semgrep_scanner import SemgrepAnalyzer
from apksec.integrations.yara_scanner import YaraAnalyzer


class AnalyzerRegistry:
    def __init__(self) -> None:
        self._analyzers: list[Analyzer] = []

    def register(self, analyzer: Analyzer) -> None:
        self._analyzers.append(analyzer)

    def all(self) -> list[Analyzer]:
        return list(self._analyzers)

    def enabled(self, names: list[str] | None = None) -> list[Analyzer]:
        if not names:
            return self.all()
        requested = {name.strip().lower() for name in names}
        return [analyzer for analyzer in self._analyzers if analyzer.name.lower() in requested]


def default_registry() -> AnalyzerRegistry:
    registry = AnalyzerRegistry()
    registry.register(ManifestAnalyzer())
    registry.register(SecretsAnalyzer())
    registry.register(NetworkAnalyzer())
    registry.register(StorageAnalyzer())
    registry.register(CryptoAnalyzer())
    registry.register(CodeSecurityAnalyzer())
    registry.register(NativeLibraryAnalyzer())
    registry.register(CertificateAnalyzer())
    registry.register(YaraAnalyzer())
    registry.register(SemgrepAnalyzer())
    return registry

