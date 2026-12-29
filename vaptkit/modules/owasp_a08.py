"""A08:2025 - Software or Data Integrity Failures.

Checks:
- Third-party scripts loaded without Subresource Integrity (SRI)
- Scripts loaded over plain HTTP on an HTTPS page (mixed content, integrity-relevant)
"""
from __future__ import annotations

import datetime as _dt
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A08:2025 - Software or Data Integrity Failures"
OWASP_2021 = "A08:2021 - Software and Data Integrity Failures"


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class OwaspA08Module(BaseModule):
    name = "owasp-a08"
    description = "A08:2025 Software or Data Integrity Failures"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        try:
            resp = self.session.get(target)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Request failed: {exc}")
            result.finished_at = _now()
            return result

        soup = BeautifulSoup(resp.text, "html.parser")
        page_host = urlparse(target).hostname
        mixed_content_found = False

        for script in soup.find_all("script", src=True):
            src = script["src"]
            full_url = urljoin(target, src)
            parsed_src = urlparse(full_url)
            is_third_party = parsed_src.hostname and parsed_src.hostname != page_host
            has_sri = bool(script.get("integrity"))

            if is_third_party and not has_sri:
                result.findings.append(Finding(
                    id=f"A08-NO-SRI-{abs(hash(full_url)) % 10000}",
                    title="Third-party script loaded without Subresource Integrity (SRI)",
                    module=self.name,
                    severity=Severity.MEDIUM,
                    description=f"Script from '{parsed_src.hostname}' is loaded without an integrity attribute.",
                    evidence=f"<script src=\"{src}\"> (no integrity attribute)",
                    remediation="Add an integrity (SRI hash) and crossorigin attribute to third-party <script>/<link> tags, or self-host critical dependencies.",
                    owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                ))

            if target.startswith("https://") and full_url.startswith("http://"):
                mixed_content_found = True
                result.findings.append(Finding(
                    id=f"A08-MIXED-CONTENT-{abs(hash(full_url)) % 10000}",
                    title="Mixed content: script loaded over plain HTTP on HTTPS page",
                    module=self.name,
                    severity=Severity.HIGH,
                    description=f"Script '{full_url}' is loaded over HTTP on an HTTPS page, allowing MITM tampering.",
                    evidence=f"<script src=\"{src}\">",
                    remediation="Serve all subresources over HTTPS; use protocol-relative or absolute HTTPS URLs.",
                    owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                ))

        if not mixed_content_found:
            result.notes.append("No mixed-content scripts detected.")

        result.finished_at = _now()
        return result
