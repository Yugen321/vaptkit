"""CVE lookup against fingerprinted software versions, using the NVD REST API.

Runs after `fingerprint`. If no fingerprint results are supplied, this module
re-runs fingerprinting itself so it can be used standalone too.
"""
from __future__ import annotations

import datetime as _dt
import time

import requests

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity
from .fingerprint import FingerprintModule

OWASP_2025 = "A03:2025 - Software Supply Chain Failures"
OWASP_2021 = "A06:2021 - Vulnerable and Outdated Components"

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


def _parse_version(v: str) -> tuple:
    parts = []
    for p in v.split("."):
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def _version_in_range(version: str, start_incl=None, start_excl=None, end_incl=None, end_excl=None) -> bool:
    v = _parse_version(version)
    try:
        if start_incl is not None and v < _parse_version(start_incl):
            return False
        if start_excl is not None and v <= _parse_version(start_excl):
            return False
        if end_incl is not None and v > _parse_version(end_incl):
            return False
        if end_excl is not None and v >= _parse_version(end_excl):
            return False
    except (TypeError, ValueError):
        return False
    return True


def _version_match_status(cve: dict, version: str) -> str:
    """Returns 'confirmed' if NVD's CPE match data says this version is affected,
    'not_affected' if CPE data explicitly excludes it, or 'unknown' if the CVE
    has no usable CPE version-range data (i.e. keyword match only)."""
    configs = cve.get("configurations", [])
    if not configs:
        return "unknown"

    saw_any_range = False
    for config in configs:
        for node in config.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if not cpe_match.get("vulnerable", True):
                    continue
                start_incl = cpe_match.get("versionStartIncluding")
                start_excl = cpe_match.get("versionStartExcluding")
                end_incl = cpe_match.get("versionEndIncluding")
                end_excl = cpe_match.get("versionEndExcluding")
                if not any([start_incl, start_excl, end_incl, end_excl]):
                    continue  # exact-CPE match with a fixed version baked in; skip, too strict to compare reliably
                saw_any_range = True
                if _version_in_range(version, start_incl, start_excl, end_incl, end_excl):
                    return "confirmed"

    return "not_affected" if saw_any_range else "unknown"


def _severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return Severity.INFO
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


class CveModule(BaseModule):
    name = "cve"
    description = "Looks up known CVEs for fingerprinted software versions via NVD"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        fp_module = FingerprintModule(self.scope_guard, self.session, self.options)
        fp_result = fp_module.run(target)
        result.errors.extend(fp_result.errors)

        products = [
            f.extra for f in fp_result.findings
            if f.extra.get("version") and f.extra.get("product") not in (None, "generator-meta")
        ]

        if not products:
            result.notes.append("No versioned software detected by fingerprint module; nothing to look up.")
            result.finished_at = _now()
            return result

        for prod in products:
            # NVD's keywordSearch does an implicit AND across all terms, and CVE
            # descriptions essentially never contain the literal "<product> <version>"
            # phrase -- querying with the version included reliably returns zero
            # results. Query by product name only, then try to confirm/narrow by
            # version using each CVE's CPE match data when NVD provides it.
            query = prod["product"]
            try:
                matches = self._query_nvd(query)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"NVD lookup failed for '{query}': {exc}")
                continue

            if not matches:
                result.notes.append(f"No CVEs found via keyword search for '{query}'.")
                continue

            version_confirmed_count = 0
            for cve in matches[:15]:  # cap per-product to keep report readable
                cve_id = cve.get("id")
                desc = next(
                    (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                    "No description available.",
                )
                metrics = cve.get("metrics", {})
                score = None
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if key in metrics and metrics[key]:
                        score = metrics[key][0]["cvssData"].get("baseScore")
                        break

                version_status = _version_match_status(cve, prod["version"])
                if version_status == "confirmed":
                    version_confirmed_count += 1

                title_suffix = {
                    "confirmed": f"confirmed affects {prod['product']} {prod['version']}",
                    "not_affected": None,  # filtered out below
                    "unknown": f"keyword-matched '{prod['product']}' (version not confirmed)",
                }[version_status]

                if version_status == "not_affected":
                    continue  # CPE data explicitly says this version is out of range

                result.findings.append(Finding(
                    id=cve_id,
                    title=f"{cve_id} {title_suffix}",
                    module=self.name,
                    severity=_severity_from_cvss(score) if version_status == "confirmed" else Severity.INFO,
                    description=desc[:500],
                    evidence=f"Matched via NVD keyword search for product '{query}'. CVSS base score: {score}. Version match: {version_status}.",
                    remediation=f"Verify applicability and upgrade {prod['product']} past the affected version if confirmed.",
                    owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                    extra={
                        "cve_id": cve_id, "product": prod["product"], "version": prod["version"],
                        "cvss": score, "version_match_status": version_status,
                    },
                ))

            if version_confirmed_count == 0:
                result.notes.append(
                    f"No CPE-confirmed version match for '{prod['product']} {prod['version']}'; "
                    "listed CVEs are product-name keyword matches only and may not apply to this "
                    "exact version. Manually cross-check against the vendor advisory."
                )

        result.notes.append(
            "CVE matches are keyword-based (product name only, since NVD's keyword search "
            "cannot reliably match on product+version together). Treat 'version not confirmed' "
            "findings as leads requiring manual verification, not confirmed vulnerabilities."
        )
        result.finished_at = _now()
        return result

    def _query_nvd(self, keyword: str, retries: int = 2) -> list[dict]:
        params = {"keywordSearch": keyword, "resultsPerPage": 100}
        for attempt in range(retries + 1):
            resp = requests.get(NVD_API, params=params, timeout=15)
            if resp.status_code == 403 or resp.status_code == 429:
                time.sleep(2 * (attempt + 1))
                continue
            resp.raise_for_status()
            data = resp.json()
            return [v["cve"] for v in data.get("vulnerabilities", [])]
        return []
