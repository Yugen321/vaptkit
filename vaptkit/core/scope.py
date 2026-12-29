"""Authorization / scope enforcement.

Every active module MUST call ScopeGuard.check(target) before sending a
single packet. There is no bypass flag. This is intentional: the tool is
built to refuse to run against anything the operator has not explicitly
declared in-scope, with an explicit authorization acknowledgement.
"""
from __future__ import annotations

import ipaddress
import socket
import sys
from dataclasses import dataclass
from fnmatch import fnmatch
from urllib.parse import urlparse

import yaml


class ScopeError(RuntimeError):
    pass


@dataclass
class ScopeConfig:
    authorized: bool
    allowed_hosts: list[str]
    excluded_hosts: list[str]
    max_requests_per_second: float
    notes: str = ""

    @classmethod
    def from_file(cls, path: str) -> "ScopeConfig":
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return cls(
            authorized=bool(data.get("authorized", False)),
            allowed_hosts=list(data.get("allowed_hosts", []) or []),
            excluded_hosts=list(data.get("excluded_hosts", []) or []),
            max_requests_per_second=float(data.get("max_requests_per_second", 5)),
            notes=str(data.get("notes", "")),
        )


def _host_of(target: str) -> str:
    """Extract bare hostname/IP from a URL, host:port, or bare host string."""
    t = target.strip()
    if "://" in t:
        return urlparse(t).hostname or t
    # strip port if present (but not IPv6 literals without brackets handling edge cases)
    if t.count(":") == 1 and not t.startswith("["):
        return t.split(":")[0]
    return t


def _matches(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower()
    host = host.lower()
    if host == pattern:
        return True
    # wildcard subdomain match: *.example.com
    if fnmatch(host, pattern):
        return True
    # CIDR match for IPs
    try:
        if "/" in pattern:
            net = ipaddress.ip_network(pattern, strict=False)
            ip = ipaddress.ip_address(host)
            return ip in net
    except ValueError:
        pass
    return False


class ScopeGuard:
    """Loaded once per run; every module asks it before touching the network."""

    def __init__(self, config: ScopeConfig, cli_confirmed: bool):
        self.config = config
        self.cli_confirmed = cli_confirmed
        self._resolved_cache: dict[str, str] = {}

        if not (self.config.authorized and self.cli_confirmed):
            raise ScopeError(
                "Authorization not confirmed.\n"
                "This tool refuses to scan anything without explicit, written "
                "authorization from the system owner (your own system, a signed "
                "pentest engagement, or a designated lab target).\n"
                "Set `authorized: true` in your scope file AND pass "
                "--confirm-authorized on the command line. Both are required."
            )
        if not self.config.allowed_hosts:
            raise ScopeError(
                "No allowed_hosts declared in scope file. Add at least one "
                "host/domain/CIDR you are authorized to test."
            )

    def check(self, target: str) -> None:
        host = _host_of(target)

        for pat in self.config.excluded_hosts:
            if _matches(host, pat):
                raise ScopeError(f"Target '{host}' is explicitly excluded in scope file.")

        if any(_matches(host, pat) for pat in self.config.allowed_hosts):
            return

        # Also try resolved IP against allowed CIDRs, in case allowed_hosts
        # lists IP ranges but the target was given as a hostname.
        try:
            ip = self._resolved_cache.get(host) or socket.gethostbyname(host)
            self._resolved_cache[host] = ip
            if any(_matches(ip, pat) for pat in self.config.allowed_hosts):
                return
        except socket.gaierror:
            pass

        raise ScopeError(
            f"Target '{host}' is not in the authorized scope "
            f"({self.config.allowed_hosts}). Refusing to proceed. "
            "Add it to allowed_hosts in the scope file if you are authorized "
            "to test it."
        )


def load_scope(path: str, cli_confirmed: bool) -> ScopeGuard:
    try:
        cfg = ScopeConfig.from_file(path)
    except FileNotFoundError:
        print(
            f"Scope file not found: {path}\n"
            "Create one with `vaptkit init-scope` before running any scan.",
            file=sys.stderr,
        )
        raise
    return ScopeGuard(cfg, cli_confirmed)
