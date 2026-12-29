"""Base class every scanning module implements."""
from __future__ import annotations

import datetime as _dt
from abc import ABC, abstractmethod

from .findings import ModuleResult


def _now() -> str:
    return _dt.datetime.utcnow().isoformat() + "Z"


class BaseModule(ABC):
    name: str = "base"
    description: str = ""

    def __init__(self, scope_guard, session=None, options: dict | None = None):
        self.scope_guard = scope_guard
        self.session = session
        self.options = options or {}

    @abstractmethod
    def run(self, target: str) -> ModuleResult:
        ...

    def _result(self, target: str, started_at: str) -> ModuleResult:
        return ModuleResult(
            module=self.name,
            target=target,
            started_at=started_at,
            finished_at=_now(),
        )
