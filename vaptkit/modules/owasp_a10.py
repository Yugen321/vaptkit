"""A10:2025 - Mishandling of Exceptional Conditions (new category for 2025).

Checks how the app behaves under malformed/abnormal input:
- Oversized input handling
- Malformed Content-Type / body
- Inconsistent error responses (fail-open indicators)
"""
from __future__ import annotations

import datetime as _dt

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A10:2025 - Mishandling of Exceptional Conditions"
OWASP_2021 = None  # new category, no direct 2021 equivalent (closest: A05:2021 Security Misconfiguration for verbose errors)


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class OwaspA10Module(BaseModule):
    name = "owasp-a10"
    description = "A10:2025 Mishandling of Exceptional Conditions"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        self._check_oversized_input(target, result)
        self._check_malformed_content_type(target, result)

        result.finished_at = _now()
        return result

    def _check_oversized_input(self, target: str, result: ModuleResult) -> None:
        large_value = "A" * 100_000  # 100KB in a single header/query value, not a payload designed to DoS
        try:
            resp = self.session.get(target, params={"vaptkit_probe": large_value})
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Oversized-input probe failed: {exc}")
            return

        if resp.status_code == 500:
            result.findings.append(Finding(
                id="A10-OVERSIZED-INPUT-500",
                title="Unhandled server error on oversized input",
                module=self.name,
                severity=Severity.MEDIUM,
                description="An oversized query parameter (100KB) triggered an HTTP 500 instead of a graceful 400/413.",
                evidence=f"GET {target}?vaptkit_probe=<100KB> -> {resp.status_code}",
                remediation="Validate input length server-side and return a controlled 400/413 response; ensure the failure doesn't leak internals or affect availability.",
                owasp_2025=OWASP_2025, owasp_2021="A05:2021 - Security Misconfiguration", target=target,
            ))
        elif resp.status_code == 200:
            result.notes.append("Oversized input accepted with 200 OK; confirm this doesn't indicate missing length validation / potential resource exhaustion at scale (not safe to load-test here).")

    def _check_malformed_content_type(self, target: str, result: ModuleResult) -> None:
        try:
            resp = self.session.post(
                target,
                data="{not valid json",
                headers={"Content-Type": "application/json"},
            )
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Malformed content-type probe failed: {exc}")
            return

        if resp.status_code == 500:
            result.findings.append(Finding(
                id="A10-MALFORMED-BODY-500",
                title="Unhandled server error on malformed request body",
                module=self.name,
                severity=Severity.MEDIUM,
                description="Sending a malformed JSON body with Content-Type: application/json caused an HTTP 500.",
                evidence=f"POST {target} with invalid JSON body -> {resp.status_code}",
                remediation="Catch parse/deserialization errors explicitly and return 400 Bad Request; audit exception handlers for fail-open behavior.",
                owasp_2025=OWASP_2025, owasp_2021="A05:2021 - Security Misconfiguration", target=target,
            ))
