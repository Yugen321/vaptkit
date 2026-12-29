"""HTTP security header audit. Maps primarily to A02:2025 - Security Misconfiguration."""
from __future__ import annotations

import datetime as _dt

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A02:2025 - Security Misconfiguration"
OWASP_2021 = "A05:2021 - Security Misconfiguration"


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


REQUIRED_HEADERS = {
    "Strict-Transport-Security": Severity.MEDIUM,
    "Content-Security-Policy": Severity.MEDIUM,
    "X-Content-Type-Options": Severity.LOW,
    "X-Frame-Options": Severity.MEDIUM,
    "Referrer-Policy": Severity.LOW,
    "Permissions-Policy": Severity.LOW,
}

INFO_LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]


class HeadersModule(BaseModule):
    name = "headers"
    description = "Audits HTTP security headers and cookie flags"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        try:
            resp = self.session.get(target)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Request failed: {exc}")
            result.finished_at = _now()
            return result

        headers = resp.headers

        for hname, sev in REQUIRED_HEADERS.items():
            if hname not in headers:
                result.findings.append(
                    Finding(
                        id=f"HDR-MISSING-{hname.upper()}",
                        title=f"Missing {hname} header",
                        module=self.name,
                        severity=sev,
                        description=(
                            f"The response does not set the '{hname}' header, "
                            "which helps mitigate common browser-side attacks."
                        ),
                        evidence=f"GET {target} -> headers: {dict(headers)}",
                        remediation=_remediation_for(hname),
                        owasp_2025=OWASP_2025,
                        owasp_2021=OWASP_2021,
                        target=target,
                    )
                )

        # HSTS present but weak
        hsts = headers.get("Strict-Transport-Security")
        if hsts and "max-age" in hsts:
            try:
                max_age = int(hsts.split("max-age=")[1].split(";")[0])
                if max_age < 15552000:  # 180 days
                    result.findings.append(
                        Finding(
                            id="HDR-HSTS-WEAK",
                            title="HSTS max-age is too short",
                            module=self.name,
                            severity=Severity.LOW,
                            description=f"HSTS max-age is {max_age}s (< 180 days recommended).",
                            evidence=f"Strict-Transport-Security: {hsts}",
                            remediation="Set max-age to at least 31536000 (1 year) and consider includeSubDomains + preload.",
                            owasp_2025=OWASP_2025,
                            owasp_2021=OWASP_2021,
                            target=target,
                        )
                    )
            except (ValueError, IndexError):
                pass

        # Information disclosure via banner headers
        for hname in INFO_LEAK_HEADERS:
            if hname in headers:
                result.findings.append(
                    Finding(
                        id=f"HDR-INFOLEAK-{hname.upper()}",
                        title=f"Server technology disclosed via {hname} header",
                        module=self.name,
                        severity=Severity.INFO,
                        description=(
                            f"The '{hname}' header reveals server/framework details "
                            f"({headers[hname]}), aiding attacker reconnaissance."
                        ),
                        evidence=f"{hname}: {headers[hname]}",
                        remediation=f"Suppress or genericize the '{hname}' header at the server/proxy level.",
                        owasp_2025=OWASP_2025,
                        owasp_2021=OWASP_2021,
                        target=target,
                    )
                )

        # Cookie flags
        set_cookie = resp.raw.headers.get_all("Set-Cookie") if hasattr(resp.raw.headers, "get_all") else None
        cookies = set_cookie or ([headers["Set-Cookie"]] if "Set-Cookie" in headers else [])
        for cookie in cookies:
            missing = []
            if "secure" not in cookie.lower():
                missing.append("Secure")
            if "httponly" not in cookie.lower():
                missing.append("HttpOnly")
            if "samesite" not in cookie.lower():
                missing.append("SameSite")
            if missing:
                cookie_name = cookie.split("=")[0]
                result.findings.append(
                    Finding(
                        id=f"HDR-COOKIE-{cookie_name.upper()}",
                        title=f"Cookie '{cookie_name}' missing flags: {', '.join(missing)}",
                        module=self.name,
                        severity=Severity.MEDIUM,
                        description=(
                            f"Cookie '{cookie_name}' is missing: {', '.join(missing)}. "
                            "This increases exposure to session theft (XSS/MITM) or CSRF."
                        ),
                        evidence=cookie,
                        remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on all session cookies.",
                        owasp_2025="A07:2025 - Authentication Failures",
                        owasp_2021="A07:2021 - Identification and Authentication Failures",
                        target=target,
                    )
                )

        result.finished_at = _now()
        return result


def _remediation_for(hname: str) -> str:
    return {
        "Strict-Transport-Security": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'.",
        "Content-Security-Policy": "Define a restrictive CSP (default-src 'self'; ...) to mitigate XSS/data injection.",
        "X-Content-Type-Options": "Add 'X-Content-Type-Options: nosniff' to prevent MIME sniffing.",
        "X-Frame-Options": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' (or frame-ancestors in CSP) to prevent clickjacking.",
        "Referrer-Policy": "Add 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
        "Permissions-Policy": "Define a Permissions-Policy to restrict powerful browser features (camera, geolocation, etc).",
    }.get(hname, "Review and add the appropriate security header.")
