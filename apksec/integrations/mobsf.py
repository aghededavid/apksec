from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MobSFConfig:
    base_url: str
    api_key: str
    timeout_seconds: int = 120


class MobSFClient:
    """Placeholder adapter for authorized MobSF integration.

    The core scanner is intentionally self-contained. This class provides a stable
    extension point for deployments that already operate a MobSF instance and want
    to enrich APKSec scans with MobSF metadata in a controlled environment.
    """

    def __init__(self, config: MobSFConfig):
        self.config = config

    def is_configured(self) -> bool:
        return bool(self.config.base_url and self.config.api_key)

