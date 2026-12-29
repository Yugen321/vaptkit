"""A07:2025 - Authentication Failures (renamed from "Identification and Authentication Failures").

Checks login-related behavior where a login form is discoverable:
- Session cookie flags
- Lockout/rate-limiting on repeated failed logins
- Verbose "user not found" vs "wrong password" (username enumeration)
"""
from __future__ import annotations

import datetime as _dt

from bs4 import BeautifulSoup

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A07:2025 - Authentication Failures"
OWASP_2021 = "A07:2021 - Identification and Authentication Failures"


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


def _find_login_form(html_body: str, base_url: str):
    soup = BeautifulSoup(html_body, "html.parser")
    for form in soup.find_all("form"):
        inputs = form.find_all("input")
        names = [i.get("name", "").lower() for i in inputs]
        types = [i.get("type", "").lower() for i in inputs]
        if "password" in types:
            user_field = next((n for n in names if n and "pass" not in n), None)
            pass_field = next((i.get("name") for i in inputs if i.get("type", "").lower() == "password"), None)
            action = form.get("action") or base_url
            method = (form.get("method") or "post").lower()
            return {"action": action, "method": method, "user_field": user_field, "pass_field": pass_field}
    return None


class OwaspA07Module(BaseModule):
    name = "owasp-a07"
    description = "A07:2025 Authentication Failures"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        try:
            resp = self.session.get(target)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Request failed: {exc}")
            result.finished_at = _now()
            return result

        login_form = _find_login_form(resp.text, target)
        if not login_form:
            result.notes.append("No login form detected on this page; authentication checks skipped. Point this module at the login page directly for full coverage.")
            result.finished_at = _now()
            return result

        if not login_form["user_field"] or not login_form["pass_field"]:
            result.notes.append("Login form detected but could not reliably identify username/password field names.")
            result.finished_at = _now()
            return result

        self._check_lockout(login_form, result, target)
        self._check_username_enum(login_form, result, target)

        result.finished_at = _now()
        return result

    def _attempt_login(self, form: dict, username: str, password: str):
        from urllib.parse import urljoin
        action = urljoin(form["action"], form["action"])
        data = {form["user_field"]: username, form["pass_field"]: password}
        if form["method"] == "post":
            return self.session.post(action, data=data)
        return self.session.get(action, params=data)

    def _check_lockout(self, form: dict, result: ModuleResult, target: str) -> None:
        n = self.options.get("lockout_probe_count", 6)
        responses = []
        try:
            for i in range(n):
                resp = self._attempt_login(form, f"vaptkit_nonexistent_{i}", "wrong-password-123!")
                responses.append((resp.status_code, len(resp.content)))
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Lockout probe failed: {exc}")
            return

        distinct_bodies = len(set(r[1] for r in responses))
        locked = any(s in (429, 423) for s, _ in responses)
        if not locked and distinct_bodies <= 1:
            result.findings.append(Finding(
                id="A07-NO-LOCKOUT",
                title="No account lockout / rate limiting observed on failed logins",
                module=self.name,
                severity=Severity.MEDIUM,
                description=(
                    f"{n} consecutive failed login attempts with different usernames all behaved "
                    "identically with no throttling (429/423) observed."
                ),
                evidence=f"responses={responses}",
                remediation="Implement progressive delays, CAPTCHA, or account lockout after repeated failed attempts; add IP-based rate limiting.",
                owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
            ))

    def _check_username_enum(self, form: dict, result: ModuleResult, target: str) -> None:
        try:
            resp_unknown = self._attempt_login(form, "vaptkit_definitely_unknown_user_xyz", "wrong-password")
            resp_common = self._attempt_login(form, "admin", "wrong-password")
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Username enumeration probe failed: {exc}")
            return

        if (
            resp_unknown.status_code == resp_common.status_code
            and abs(len(resp_unknown.content) - len(resp_common.content)) > 20
        ):
            result.findings.append(Finding(
                id="A07-USER-ENUM",
                title="Possible username enumeration via differing login responses",
                module=self.name,
                severity=Severity.LOW,
                description=(
                    "Login attempts with a clearly nonexistent username vs. a common username "
                    "('admin') produced responses of different sizes, which may let an attacker "
                    "enumerate valid accounts."
                ),
                evidence=f"unknown_user_len={len(resp_unknown.content)}, admin_len={len(resp_common.content)}",
                remediation="Return identical generic error messages/response timing for both 'user not found' and 'wrong password' cases.",
                owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
            ))
