"""Shared helper to detect SPA catch-all routers / custom error pages that
return HTTP 200 (or any fixed status) with identical content for every path.

Without this, any module that probes a list of candidate paths (admin panels,
sensitive files, directories) would misreport every single candidate as
"found" on a target whose router just serves the same shell page everywhere.
"""
from __future__ import annotations

import re
import uuid

_HEX_TOKEN = re.compile(r"\b[0-9a-f]{16,}\b", re.I)
_ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T[\d:.]+Z?")


def normalize_body(body: str) -> str:
    """Strip per-request-unique bits (nonces/timestamps) so two responses to
    different, both-nonexistent paths still compare equal."""
    body = _HEX_TOKEN.sub("", body)
    body = _ISO_TS.sub("", body)
    return body.strip()


class BaselineFingerprint:
    """Fingerprints a target's response to a guaranteed-nonexistent path, then
    lets callers check whether a candidate response is indistinguishable from it.
    """

    def __init__(self, session, base_url: str):
        self.session = session
        self.base_url = base_url.rstrip("/")
        self.status: int | None = None
        self.body: str | None = None
        self.error: str | None = None
        self._probe()

    def _probe(self) -> None:
        probe_url = f"{self.base_url}/__vaptkit_baseline_{uuid.uuid4().hex}__"
        try:
            resp = self.session.get(probe_url)
            self.status = resp.status_code
            self.body = normalize_body(resp.text if resp.content else "")
        except Exception as exc:  # noqa: BLE001
            self.error = str(exc)

    def matches(self, resp) -> bool:
        """True if `resp` looks like the same catch-all/error response as baseline,
        meaning the probed path should NOT be treated as a genuine hit."""
        if self.body is None:
            return False
        if resp.status_code != self.status:
            return False
        return normalize_body(resp.text if resp.content else "") == self.body
