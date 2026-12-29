"""Rate-limited HTTP client shared by all modules.

Centralizing requests here means every module automatically respects the
scope guard's rate limit and a single User-Agent/timeout policy, and we can
add global safety behavior (e.g. refusing to follow redirects out of scope)
in one place.
"""
from __future__ import annotations

import threading
import time
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter

DEFAULT_TIMEOUT = 10
USER_AGENT = "vaptkit/0.1 (authorized-security-assessment)"


class RateLimiter:
    def __init__(self, max_per_second: float):
        self.min_interval = 1.0 / max_per_second if max_per_second > 0 else 0
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            sleep_for = self.min_interval - elapsed
            if sleep_for > 0:
                time.sleep(sleep_for)
            self._last = time.monotonic()


class ScopedSession:
    """requests.Session wrapper that enforces scope + rate limit on every call.

    Optionally routes traffic through a local Burp Suite proxy (burp_proxy=
    {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}) so
    every request is visible live in Burp's Proxy history, and/or records
    every request/response pair for later export to a Burp-importable file
    (burp_recorder=BurpTrafficRecorder() instance).
    """

    def __init__(self, scope_guard, max_per_second: float = 5, verify_tls: bool = True,
                 burp_proxy: dict | None = None, burp_recorder=None):
        self.scope_guard = scope_guard
        self.rate_limiter = RateLimiter(max_per_second)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.session.mount("http://", HTTPAdapter(max_retries=1))
        self.session.mount("https://", HTTPAdapter(max_retries=1))
        self.verify_tls = verify_tls
        self.burp_proxy = burp_proxy
        self.burp_recorder = burp_recorder
        if burp_proxy:
            self.session.proxies.update(burp_proxy)
            # Burp's proxy presents its own CA cert for HTTPS interception;
            # verifying against the public CA bundle would fail every HTTPS
            # request. The user must install/trust Burp's CA, or we skip TLS
            # verification for traffic explicitly routed through the proxy.
            self.verify_tls = False

    def request(self, method: str, url: str, **kwargs):
        self.scope_guard.check(url)
        self.rate_limiter.wait()
        kwargs.setdefault("timeout", DEFAULT_TIMEOUT)
        kwargs.setdefault("verify", self.verify_tls)
        kwargs.setdefault("allow_redirects", False)  # inspect redirects manually
        resp = self.session.request(method, url, **kwargs)
        if self.burp_recorder is not None:
            self.burp_recorder.record(resp)
        return resp

    def get(self, url: str, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs):
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs):
        return self.request("HEAD", url, **kwargs)

    def follow_redirects(self, url: str, max_hops: int = 5, **kwargs):
        """Follow redirects manually, re-checking scope at every hop."""
        history = []
        current = url
        for _ in range(max_hops):
            resp = self.get(current, **kwargs)
            history.append(resp)
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location")
                if not loc:
                    break
                current = requests.compat.urljoin(current, loc)
                continue
            break
        return history


def same_site(url_a: str, url_b: str) -> bool:
    return urlparse(url_a).hostname == urlparse(url_b).hostname
