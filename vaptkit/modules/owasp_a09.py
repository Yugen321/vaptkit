"""A09:2025 - Security Logging & Alerting Failures.

This category is NOT externally verifiable by a black-box scanner — whether
logging/alerting exists is an internal implementation detail. Rather than
fabricate a finding, this module always reports a single INFO note pointing
to the manual review needed, consistent with the rest of the report's
"don't imply false confidence" policy.
"""
from __future__ import annotations

import datetime as _dt

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A09:2025 - Security Logging & Alerting Failures"
OWASP_2021 = "A09:2021 - Security Logging and Monitoring Failures"


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class OwaspA09Module(BaseModule):
    name = "owasp-a09"
    description = "A09:2025 Security Logging & Alerting Failures (not externally verifiable)"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        result.findings.append(Finding(
            id="A09-MANUAL-REVIEW-REQUIRED",
            title="Security logging & alerting cannot be assessed via external scanning",
            module=self.name,
            severity=Severity.INFO,
            description=(
                "Whether security-relevant events (failed logins, access-control violations, "
                "input validation failures) are logged and alerted on cannot be determined from "
                "outside the application. This requires internal review."
            ),
            evidence="N/A - not externally testable",
            remediation=(
                "Manually verify: (1) auth failures, access-control failures, and server-side "
                "validation failures are logged with enough context to identify malicious accounts; "
                "(2) logs are in a format consumable by a SIEM; (3) high-value transactions have an "
                "audit trail with integrity protection; (4) alerting thresholds exist for suspicious "
                "patterns (e.g. many failed logins) with an effective response plan."
            ),
            owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
            not_externally_verifiable=True,
        ))

        result.finished_at = _now()
        return result
