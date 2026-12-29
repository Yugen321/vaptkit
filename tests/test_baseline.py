"""Regression test for the SPA-catch-all false-positive bug.

A target whose router returns an identical 200 page for every path (common
with Angular/React SPAs and some custom error pages) must NOT cause every
candidate path in misconfig/owasp-a01 to be reported as a hit.
"""
from types import SimpleNamespace

from vaptkit.core.baseline import BaselineFingerprint, normalize_body


class FakeSession:
    """Mimics ScopedSession.get() for a server that 200s identically on any path."""

    def __init__(self, fixed_body: str, fixed_status: int = 200, real_paths: dict | None = None):
        self.fixed_body = fixed_body
        self.fixed_status = fixed_status
        self.real_paths = real_paths or {}

    def get(self, url, **kwargs):
        for path, (status, body) in self.real_paths.items():
            if url.endswith(path):
                return SimpleNamespace(status_code=status, text=body, content=body.encode())
        return SimpleNamespace(status_code=self.fixed_status, text=self.fixed_body, content=self.fixed_body.encode())


def test_spa_catchall_is_recognized_as_baseline():
    session = FakeSession(fixed_body="<html>Juice Shop SPA shell</html>")
    baseline = BaselineFingerprint(session, "https://example.test")

    candidate = session.get("https://example.test/.env")
    assert baseline.matches(candidate), "SPA catch-all response must be recognized as non-hit"


def test_genuinely_different_response_is_not_baseline():
    session = FakeSession(
        fixed_body="<html>SPA shell</html>",
        real_paths={"/.env": (200, "DB_PASSWORD=supersecret\nAPI_KEY=xyz")},
    )
    baseline = BaselineFingerprint(session, "https://example.test")

    hit = session.get("https://example.test/.env")
    assert not baseline.matches(hit), "A genuinely different body must not be treated as baseline"


def test_normalize_body_ignores_nonces_and_timestamps():
    a = "token=deadbeefdeadbeef1234 at 2024-01-01T00:00:00Z"
    b = "token=00112233445566778899 at 2024-06-15T12:34:56Z"
    assert normalize_body(a) == normalize_body(b)
