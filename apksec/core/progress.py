from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Callable


@dataclass(frozen=True)
class ProgressEvent:
    scan_id: str
    stage: str
    message: str
    percent: int | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


ProgressCallback = Callable[[ProgressEvent], None]


def noop_progress(_: ProgressEvent) -> None:
    return None
