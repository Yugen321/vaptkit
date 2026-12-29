"""A01:2025 - Broken Access Control (SSRF has been merged into this category).

Checks:
- Common admin/sensitive paths reachable without auth
- Sequential/predictable numeric IDs in URLs (IDOR heuristic)
- SSRF: parameters that look like they accept a URL are probed with a
  safe, attacker-controlled-callback-free payload (internal metadata IP and
  a clearly-caller-supplied callback if provided via options['ssrf_callback']).
"""
from __future__ import annotations

import datetime as _dt
import re
from urllib.parse import urlencode, urlparse

from ..core.base import BaseModule
from ..core.baseline import BaselineFingerprint
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A01:2025 - Broken Access Control"
OWASP_2021 = "A01:2021 - Broken Access Control"

SENSITIVE_ADMIN_PATHS = [
    "/admin/", "/administrator/", "/manage/", "/dashboard/", "/wp-admin/",
    "/console/", "/.well-known/", "/api/internal/", "/debug/",
]

URL_LIKE_PARAM_NAMES = re.compile(r"(url|uri|path|dest|redirect|callback|target|src|fetch|image)", re.I)

# Non-exfiltrating SSRF canaries: cloud metadata IP (will just 200/timeout, we only check
# reachability behavior/timing, never read back secret content) and localhost loopback.
SSRF_PROBES = ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:80/"]


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class OwaspA01Module(BaseModule):
    name = "owasp-a01"
    description = "A01:2025 Broken Access Control (incl. SSRF)"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)
        base = target.rstrip("/")

        self._check_admin_paths(base, result, target)
        self._check_idor_pattern(target, result)
        self._check_ssrf(target, result)

        result.finished_at = _now()
        return result

    def _check_admin_paths(self, base: str, result: ModuleResult, target: str) -> None:
        baseline = BaselineFingerprint(self.session, base)
        if baseline.error:
            result.errors.append(f"Baseline probe failed: {baseline.error}")

        for path in SENSITIVE_ADMIN_PATHS:
            url = base + path
            try:
                resp = self.session.get(url)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"Request to {url} failed: {exc}")
                continue
            if baseline.matches(resp):
                # Same content as a known-nonexistent path (SPA catch-all / custom
                # error page) -- not a genuine hit.
                continue
            if resp.status_code == 200:
                result.findings.append(Finding(
                    id=f"A01-ADMIN-{path.strip('/').upper().replace('/', '-')}",
                    title=f"Sensitive path reachable without redirect to auth: {path}",
                    module=self.name,
                    severity=Severity.MEDIUM,
                    description=(
                        f"GET {path} returned HTTP 200 directly rather than redirecting to a "
                        "login page or returning 401/403."
                    ),
                    evidence=f"GET {url} -> {resp.status_code}",
                    remediation="Ensure sensitive/admin endpoints enforce authentication and authorization server-side, not just via UI hiding.",
                    owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                ))

    def _check_idor_pattern(self, target: str, result: ModuleResult) -> None:
        parsed = urlparse(target)
        m = re.search(r"(\d+)(?!.*\d)", parsed.path)
        if not m:
            return
        original_id = int(m.group(1))
        test_id = original_id + 1 if original_id > 0 else original_id + 100
        test_path = parsed.path[: m.start(1)] + str(test_id) + parsed.path[m.end(1):]
        test_url = f"{parsed.scheme}://{parsed.netloc}{test_path}"
        if parsed.query:
            test_url += f"?{parsed.query}"

        try:
            original_resp = self.session.get(target)
            test_resp = self.session.get(test_url)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"IDOR heuristic probe failed: {exc}")
            return

        if (
            original_resp.status_code == 200
            and test_resp.status_code == 200
            and original_resp.content != test_resp.content
            and len(test_resp.content) > 0
        ):
            result.findings.append(Finding(
                id="A01-IDOR-HEURISTIC",
                title="Possible IDOR: sequential numeric ID returns different, accessible record",
                module=self.name,
                severity=Severity.MEDIUM,
                description=(
                    f"Incrementing a numeric ID in the URL ({original_id} -> {test_id}) returned "
                    "a different 200 OK response without an authorization check being evident."
                ),
                evidence=f"{target} vs {test_url}, both HTTP 200 with differing bodies",
                remediation=(
                    "Verify server-side authorization checks that the requesting user owns/may "
                    "access the referenced record; do not rely on ID obscurity. Manual confirmation "
                    "required — this is a heuristic, not a confirmed IDOR."
                ),
                owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
            ))
            result.notes.append("IDOR finding is a heuristic signal; manually verify with two distinct authenticated sessions.")

    def _check_ssrf(self, target: str, result: ModuleResult) -> None:
        parsed = urlparse(target)
        if not parsed.query:
            return
        params = dict(p.split("=", 1) for p in parsed.query.split("&") if "=" in p)
        url_like = [p for p in params if URL_LIKE_PARAM_NAMES.search(p)]
        if not url_like:
            return

        callback = self.options.get("ssrf_callback")
        probes = [callback] if callback else SSRF_PROBES

        for param in url_like:
            for probe in probes:
                test_params = dict(params)
                test_params[param] = probe
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params)}"
                try:
                    resp = self.session.get(test_url)
                except Exception:  # noqa: BLE001
                    continue

                suspicious = resp.status_code in (200, 500) and resp.elapsed.total_seconds() > 3
                if suspicious:
                    result.findings.append(Finding(
                        id=f"A01-SSRF-{param.upper()}",
                        title=f"Possible SSRF via '{param}' parameter",
                        module=self.name,
                        severity=Severity.HIGH,
                        description=(
                            f"Parameter '{param}' accepts a URL-like value; probing with an internal/"
                            f"metadata-style target produced a slow/unusual response ({resp.elapsed.total_seconds():.1f}s, "
                            f"HTTP {resp.status_code}), consistent with the server attempting to fetch it server-side."
                        ),
                        evidence=f"GET {test_url} -> {resp.status_code} in {resp.elapsed.total_seconds():.2f}s",
                        remediation=(
                            "Validate/allow-list destination URLs server-side; block requests to private/"
                            "link-local IP ranges and cloud metadata endpoints; use a dedicated egress proxy."
                        ),
                        owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                    ))
                    result.notes.append(
                        "SSRF finding is timing/behavior-based, not confirmed exfiltration; "
                        "verify manually with an out-of-band listener (e.g. your own callback via ssrf_callback option)."
                    )
