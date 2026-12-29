"""Passive-ish subdomain enumeration: small built-in wordlist + DNS resolution.

Kept intentionally lightweight (no third-party API keys required). Each
resolved subdomain is still scope-checked before any HTTP follow-up module
is allowed to touch it.
"""
from __future__ import annotations

import concurrent.futures
import datetime as _dt
import socket

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A02:2025 - Security Misconfiguration"
OWASP_2021 = "A05:2021 - Security Misconfiguration"

WORDLIST = [
    "www", "mail", "ftp", "dev", "staging", "test", "api", "admin", "portal",
    "vpn", "remote", "webmail", "ns1", "ns2", "cpanel", "autodiscover",
    "m", "app", "secure", "login", "cdn", "static", "beta", "demo", "internal",
    "git", "jenkins", "jira", "confluence", "grafana", "kibana", "monitor",
]


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class SubdomainModule(BaseModule):
    name = "subdomain"
    description = "Enumerates subdomains via DNS resolution against a small built-in wordlist"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        domain = target
        if "://" in target:
            from urllib.parse import urlparse
            domain = urlparse(target).hostname

        self.scope_guard.check(domain)

        # Base domain scope check covers subdomains via wildcard pattern in scope file
        # (e.g. "*.example.com"); we still re-check each hit individually below.
        wordlist = self.options.get("wordlist", WORDLIST)

        def resolve(sub: str):
            fqdn = f"{sub}.{domain}"
            try:
                ip = socket.gethostbyname(fqdn)
                return fqdn, ip
            except socket.gaierror:
                return None

        found = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as pool:
            futures = [pool.submit(resolve, w) for w in wordlist]
            for fut in concurrent.futures.as_completed(futures):
                r = fut.result()
                if r:
                    found.append(r)

        for fqdn, ip in found:
            try:
                self.scope_guard.check(fqdn)
            except Exception:  # noqa: BLE001
                result.notes.append(f"Discovered {fqdn} ({ip}) but it is outside declared scope; not following up.")
                continue
            result.findings.append(Finding(
                id=f"SUB-{fqdn.upper().replace('.', '-')}",
                title=f"Subdomain discovered: {fqdn}",
                module=self.name,
                severity=Severity.INFO,
                description=f"{fqdn} resolves to {ip}.",
                evidence=f"{fqdn} -> {ip}",
                remediation="Confirm this subdomain is intended to be public; decommission unused subdomains to reduce attack surface.",
                owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                extra={"fqdn": fqdn, "ip": ip},
            ))

        result.notes.append(f"Tried {len(wordlist)} candidates, {len(found)} resolved.")
        result.finished_at = _now()
        return result
