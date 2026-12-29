"""Technology/version fingerprinting. Feeds the cve module and A03 supply-chain checks."""
from __future__ import annotations

import datetime as _dt
import re

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A03:2025 - Software Supply Chain Failures"
OWASP_2021 = "A06:2021 - Vulnerable and Outdated Components"


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


# (regex on header or body, product name, version group index)
HEADER_SIGNATURES = [
    (re.compile(r"nginx/([\d.]+)", re.I), "nginx"),
    (re.compile(r"Apache/([\d.]+)", re.I), "Apache httpd"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "Microsoft IIS"),
    (re.compile(r"PHP/([\d.]+)", re.I), "PHP"),
    (re.compile(r"OpenSSL/([\d.]+)", re.I), "OpenSSL"),
]

BODY_SIGNATURES = [
    (re.compile(r"wp-content|wp-includes", re.I), "WordPress", None),
    (re.compile(r"Powered by vBulletin", re.I), "vBulletin", None),
    (re.compile(r"Joomla!", re.I), "Joomla", None),
    (re.compile(r"Drupal.settings", re.I), "Drupal", None),
    (re.compile(r"jquery[-.](\d+\.\d+\.\d+)", re.I), "jQuery", 1),
    (re.compile(r"bootstrap[-.](\d+\.\d+\.\d+)", re.I), "Bootstrap", 1),
]

GENERATOR_META = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.I)


class FingerprintModule(BaseModule):
    name = "fingerprint"
    description = "Identifies server software, frameworks, and library versions"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        try:
            resp = self.session.get(target)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Request failed: {exc}")
            result.finished_at = _now()
            return result

        detected: list[dict] = []

        header_blob = " | ".join(f"{k}: {v}" for k, v in resp.headers.items())
        for regex, product in HEADER_SIGNATURES:
            m = regex.search(header_blob)
            if m:
                detected.append({"product": product, "version": m.group(1), "source": "header"})

        body = resp.text if resp.content else ""
        for regex, product, group in BODY_SIGNATURES:
            m = regex.search(body)
            if m:
                version = m.group(group) if group else None
                detected.append({"product": product, "version": version, "source": "body"})

        gm = GENERATOR_META.search(body)
        if gm:
            detected.append({"product": "generator-meta", "version": gm.group(1), "source": "meta"})

        for d in detected:
            version_str = f" {d['version']}" if d.get("version") else ""
            result.findings.append(Finding(
                id=f"FP-{d['product'].upper().replace(' ', '-')}",
                title=f"Detected {d['product']}{version_str}",
                module=self.name,
                severity=Severity.INFO,
                description=f"Fingerprinted via {d['source']}: {d['product']}{version_str}.",
                evidence=str(d),
                remediation="Not a vulnerability by itself; feed into cve module to check for known CVEs against this version, and minimize version disclosure where feasible.",
                owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                extra=d,
            ))

        result.notes.append(f"{len(detected)} technology signature(s) detected.")
        result.finished_at = _now()
        return result
