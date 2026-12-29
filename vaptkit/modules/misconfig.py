"""Security misconfiguration checks: exposed files, directory listing, verbose errors.

Maps to A02:2025 - Security Misconfiguration. Only ever performs safe GET
requests against well-known paths; never writes/deletes/brute-forces
credentials.
"""
from __future__ import annotations

import datetime as _dt

from ..core.base import BaseModule
from ..core.baseline import BaselineFingerprint
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A02:2025 - Security Misconfiguration"
OWASP_2021 = "A05:2021 - Security Misconfiguration"

SENSITIVE_PATHS = {
    "/.git/HEAD": ("Exposed .git directory", Severity.HIGH,
                   "Source code / history may be fully reconstructable. Remove .git from the web root or block access."),
    "/.env": ("Exposed .env file", Severity.CRITICAL,
              "Environment files often contain secrets/DB credentials. Remove from web root immediately and rotate any exposed secrets."),
    "/.svn/entries": ("Exposed .svn directory", Severity.HIGH,
                       "SVN metadata can expose source code. Remove from web root."),
    "/wp-config.php.bak": ("Exposed WordPress config backup", Severity.CRITICAL,
                            "Backup file may contain DB credentials. Remove and rotate credentials."),
    "/backup.zip": ("Exposed backup archive", Severity.HIGH, "Remove public backup files; store backups outside the web root."),
    "/.DS_Store": ("Exposed .DS_Store", Severity.LOW, "Can reveal directory structure. Remove from web root."),
    "/server-status": ("Apache server-status exposed", Severity.MEDIUM, "Restrict access to server-status to internal IPs only."),
    "/phpinfo.php": ("phpinfo() exposed", Severity.MEDIUM, "Reveals detailed server config; remove from production."),
    "/.well-known/security.txt": ("security.txt present", Severity.INFO, "Informational — good practice, not a finding to fix."),
    "/admin": ("Admin panel reachable at default path", Severity.LOW, "Confirm authentication is enforced; consider restricting by IP/VPN."),
    "/swagger-ui.html": ("Swagger UI exposed", Severity.LOW, "API documentation reachable externally; confirm no sensitive internal APIs are documented publicly."),
    "/actuator/health": ("Spring Boot Actuator exposed", Severity.MEDIUM, "Actuator endpoints can leak internals; restrict or disable in production."),
}

ERROR_MARKERS = [
    "Warning: ",
    "Fatal error:",
    "Traceback (most recent call last)",
    "Microsoft OLE DB Provider",
    "ORA-01756",
    "System.Data.SqlClient",
    "at System.Web.",
]


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class MisconfigModule(BaseModule):
    name = "misconfig"
    description = "Checks for exposed sensitive files, directory listing, and verbose errors"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)
        base = target.rstrip("/")

        baseline = BaselineFingerprint(self.session, base)
        if baseline.error:
            result.errors.append(f"Baseline probe failed: {baseline.error}")

        for path, (title, sev, remediation) in SENSITIVE_PATHS.items():
            url = base + path
            try:
                resp = self.session.get(url)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"Request to {url} failed: {exc}")
                continue

            if baseline.matches(resp):
                # Server returns the same content for this path as for a known-nonexistent
                # path (common with SPA catch-all routers / custom 200 error pages).
                # Treat as "not actually present" rather than a false-positive hit.
                continue

            if resp.status_code == 200 and len(resp.content) > 0:
                if sev == Severity.INFO and "security.txt" in path:
                    # Only report as a finding if present (informational note)
                    result.findings.append(Finding(
                        id="MISC-SECURITYTXT-PRESENT", title=title, module=self.name,
                        severity=Severity.INFO, description="security.txt found.", evidence=url,
                        remediation=remediation, owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                    ))
                    continue
                result.findings.append(Finding(
                    id=f"MISC-{path.strip('/').upper().replace('/', '-').replace('.', '')}",
                    title=title,
                    module=self.name,
                    severity=sev,
                    description=f"Path '{path}' returned HTTP 200 with content.",
                    evidence=f"GET {url} -> {resp.status_code}, {len(resp.content)} bytes",
                    remediation=remediation,
                    owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                ))

        # Directory listing check on base and /uploads, /images, /assets common dirs
        for path in ["/", "/uploads/", "/images/", "/assets/", "/files/"]:
            url = base + path
            try:
                resp = self.session.get(url)
            except Exception:  # noqa: BLE001
                continue
            if baseline.matches(resp):
                continue
            body = resp.text if resp.content else ""
            if resp.status_code == 200 and ("Index of /" in body or "<title>Directory listing for" in body):
                result.findings.append(Finding(
                    id=f"MISC-DIRLISTING-{path.strip('/').upper() or 'ROOT'}",
                    title=f"Directory listing enabled at {path}",
                    module=self.name,
                    severity=Severity.MEDIUM,
                    description=f"Server returns a browsable directory index at '{path}'.",
                    evidence=f"GET {url} -> directory index content detected",
                    remediation="Disable directory listing (autoindex off / Options -Indexes) on the web server.",
                    owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                ))

        # Verbose error check: request a path likely to 404/500 and inspect body for stack traces
        probe_url = base + "/__vaptkit_probe_nonexistent__"
        try:
            resp = self.session.get(probe_url)
            body = resp.text if resp.content else ""
            for marker in ERROR_MARKERS:
                if marker in body:
                    result.findings.append(Finding(
                        id="MISC-VERBOSE-ERROR",
                        title="Verbose error output exposes stack trace / internals",
                        module=self.name,
                        severity=Severity.MEDIUM,
                        description=f"Response contains debug/error detail (marker: '{marker.strip()}').",
                        evidence=f"GET {probe_url} -> contains '{marker.strip()}'",
                        remediation="Disable debug mode in production; return generic error pages.",
                        owasp_2025="A10:2025 - Mishandling of Exceptional Conditions",
                        owasp_2021="A05:2021 - Security Misconfiguration",
                        target=target,
                    ))
                    break
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Verbose-error probe failed: {exc}")

        result.finished_at = _now()
        return result
