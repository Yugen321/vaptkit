"""Shared finding/result model used by every module."""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @property
    def rank(self) -> int:
        order = {
            "Critical": 0,
            "High": 1,
            "Medium": 2,
            "Low": 3,
            "Info": 4,
        }
        return order[self.value]


@dataclass
class Finding:
    """A single VAPT finding, normalized across all modules."""

    id: str                      # stable short id, e.g. HDR-001
    title: str
    module: str                  # module that produced it, e.g. "headers"
    severity: Severity
    description: str
    evidence: str = ""
    remediation: str = ""
    owasp_2025: Optional[str] = None   # e.g. "A02:2025 - Security Misconfiguration"
    owasp_2021: Optional[str] = None   # back-compat tag, e.g. "A05:2021 - Security Misconfiguration"
    cwe: Optional[str] = None
    target: str = ""
    not_externally_verifiable: bool = False
    extra: dict = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: _dt.datetime.utcnow().isoformat() + "Z")

    def to_dict(self) -> dict[str, Any]:
        d = {
            "id": self.id,
            "title": self.title,
            "module": self.module,
            "severity": self.severity.value,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "owasp_2025": self.owasp_2025,
            "owasp_2021": self.owasp_2021,
            "cwe": self.cwe,
            "target": self.target,
            "not_externally_verifiable": self.not_externally_verifiable,
            "timestamp": self.timestamp,
        }
        if self.extra:
            d["extra"] = self.extra
        return d


@dataclass
class ModuleResult:
    """Result bundle returned by every module's run()."""

    module: str
    target: str
    started_at: str
    finished_at: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "notes": self.notes,
        }
