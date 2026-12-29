"""A06:2025 - Insecure Design.

Automated testing can only flag heuristic signals here (rate limiting
absence, verbose business-logic errors); real insecure-design review
requires manual threat modeling. Findings are explicitly framed as
heuristics requiring manual follow-up.
"""
from __future__ import annotations

import datetime as _dt
import time

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A06:2025 - Insecure Design"
OWASP_2021 = "A04:2021 - Insecure Design"


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class OwaspA06Module(BaseModule):
    name = "owasp-a06"
    description = "A06:2025 Insecure Design (heuristic signals only)"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        self._check_rate_limiting(target, result)

        result.notes.append(
            "Insecure Design is primarily assessed via manual threat modeling and business-logic "
            "review. This module only surfaces automatable heuristic signals (e.g. absent rate "
            "limiting); a clean result here does NOT mean the application's design is sound."
        )
        result.finished_at = _now()
        return result

    def _check_rate_limiting(self, target: str, result: ModuleResult) -> None:
        n = self.options.get("rate_probe_count", 8)
        statuses = []
        start = time.monotonic()
        try:
            for _ in range(n):
                resp = self.session.get(target)
                statuses.append(resp.status_code)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Rate-limit probe failed: {exc}")
            return
        elapsed = time.monotonic() - start

        throttled = any(s in (429, 503) for s in statuses)
        if not throttled:
            result.findings.append(Finding(
                id="A06-NO-RATE-LIMIT",
                title="No rate limiting observed on repeated requests",
                module=self.name,
                severity=Severity.LOW,
                description=(
                    f"{n} rapid requests in {elapsed:.1f}s all returned non-throttling status codes "
                    f"({set(statuses)}). This is a heuristic signal only — absence of rate limiting "
                    "on this one endpoint does not confirm a design flaw application-wide."
                ),
                evidence=f"statuses={statuses}",
                remediation="Apply rate limiting / abuse detection on sensitive and resource-intensive endpoints (login, search, export, password reset).",
                owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
            ))
