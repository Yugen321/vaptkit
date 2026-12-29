"""Non-destructive injection probes: reflected XSS, error-based SQLi, command-injection markers.

Maps to A05:2025 - Injection. All payloads are detection-only: they look for
reflection or error strings, never attempt to exfiltrate data, write files,
or execute destructive commands.
"""
from __future__ import annotations

import datetime as _dt
import html
import re
import uuid
from urllib.parse import urlencode, urljoin, urlparse

from bs4 import BeautifulSoup

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A05:2025 - Injection"
OWASP_2021 = "A03:2021 - Injection"

SQL_ERROR_MARKERS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "sqlstate",
    "pg_query():",
    "ora-01756",
    "microsoft ole db provider for odbc drivers",
    "sqlite3.operationalerror",
]

CMD_INJECTION_MARKERS = [
    "uid=0(root)", "uid=", "root:x:0:0:", "/bin/sh:", "'sh' is not recognized",
]


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class InjectionModule(BaseModule):
    name = "injection"
    description = "Non-destructive XSS/SQLi/command-injection detection on discovered forms and query params"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        try:
            resp = self.session.get(target)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Request failed: {exc}")
            result.finished_at = _now()
            return result

        forms = self._extract_forms(resp.text, target)
        if not forms:
            result.notes.append("No HTML forms found on the page; injection probing limited to query params (if any).")

        for form in forms:
            self._probe_form(form, result, target)

        parsed = urlparse(target)
        if parsed.query:
            self._probe_query_params(target, result)

        result.finished_at = _now()
        return result

    def _extract_forms(self, html_body: str, base_url: str) -> list[dict]:
        soup = BeautifulSoup(html_body, "html.parser")
        forms = []
        for form in soup.find_all("form"):
            action = form.get("action") or base_url
            method = (form.get("method") or "get").lower()
            inputs = []
            for inp in form.find_all(["input", "textarea"]):
                name = inp.get("name")
                if name:
                    inputs.append(name)
            if inputs:
                forms.append({
                    "action": urljoin(base_url, action),
                    "method": method,
                    "inputs": inputs,
                })
        return forms

    def _probe_form(self, form: dict, result: ModuleResult, target: str) -> None:
        marker = f"vaptkit_{uuid.uuid4().hex[:8]}"
        xss_payload = f"<script>/*{marker}*/</script>"
        sqli_payload = "' OR '1'='1"
        cmd_payload = "; id #"

        for payload, kind in [(xss_payload, "xss"), (sqli_payload, "sqli"), (cmd_payload, "cmdi")]:
            data = {name: payload for name in form["inputs"]}
            try:
                if form["method"] == "post":
                    resp = self.session.post(form["action"], data=data)
                else:
                    resp = self.session.get(form["action"], params=data)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"Probe request to {form['action']} failed: {exc}")
                continue

            body = resp.text if resp.content else ""
            self._check_response(body, kind, form["action"], result, target, marker)

    def _probe_query_params(self, target: str, result: ModuleResult) -> None:
        parsed = urlparse(target)
        params = dict(p.split("=", 1) for p in parsed.query.split("&") if "=" in p)
        marker = f"vaptkit_{uuid.uuid4().hex[:8]}"

        for payload, kind in [
            (f"<script>/*{marker}*/</script>", "xss"),
            ("' OR '1'='1", "sqli"),
            ("; id #", "cmdi"),
        ]:
            test_params = {k: payload for k in params}
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params)}"
            try:
                resp = self.session.get(test_url)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"Query-param probe to {test_url} failed: {exc}")
                continue
            body = resp.text if resp.content else ""
            self._check_response(body, kind, test_url, result, target, marker)

    def _check_response(self, body: str, kind: str, location: str, result: ModuleResult, target: str, marker: str) -> None:
        lower = body.lower()

        if kind == "xss" and (marker in body or f"/*{marker}*/" in html.unescape(body)):
            if f"<script>/*{marker}*/</script>" in body:
                result.findings.append(Finding(
                    id="INJ-XSS-REFLECTED",
                    title="Reflected XSS: input echoed back unescaped",
                    module=self.name,
                    severity=Severity.HIGH,
                    description="A unique marker script tag was reflected verbatim in the response without encoding.",
                    evidence=f"Payload reflected at {location}",
                    remediation="Context-aware output encode all user input; adopt a strict CSP as defense in depth.",
                    owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                ))

        if kind == "sqli":
            for sql_marker in SQL_ERROR_MARKERS:
                if sql_marker in lower:
                    result.findings.append(Finding(
                        id="INJ-SQLI-ERROR",
                        title="Possible SQL injection (database error disclosed)",
                        module=self.name,
                        severity=Severity.CRITICAL,
                        description=f"Injecting a SQL meta-character payload produced a database error ('{sql_marker}').",
                        evidence=f"Request to {location} triggered DB error pattern: '{sql_marker}'",
                        remediation="Use parameterized queries / prepared statements everywhere; never concatenate user input into SQL.",
                        owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                    ))
                    break

        if kind == "cmdi":
            for cmd_marker in CMD_INJECTION_MARKERS:
                if cmd_marker in lower:
                    result.findings.append(Finding(
                        id="INJ-CMDI",
                        title="Possible OS command injection",
                        module=self.name,
                        severity=Severity.CRITICAL,
                        description=f"Injected shell metacharacters produced command-execution-like output ('{cmd_marker}').",
                        evidence=f"Request to {location} returned marker: '{cmd_marker}'",
                        remediation="Avoid shelling out with user input; use safe APIs/allow-lists and strict input validation.",
                        owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                    ))
                    break
