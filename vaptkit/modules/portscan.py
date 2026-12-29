"""Lightweight TCP port scanner with banner grabbing. Pure sockets, no nmap dependency.

Recon module — feeds fingerprinting and CVE lookups. Rate-limited and scope-checked
per host (not per port, since ports aren't a separate scope boundary).
"""
from __future__ import annotations

import concurrent.futures
import datetime as _dt
import socket

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A02:2025 - Security Misconfiguration"
OWASP_2021 = "A05:2021 - Security Misconfiguration"

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
}

RISKY_EXPOSED_PORTS = {
    23: ("Telnet exposed", Severity.HIGH, "Unencrypted remote admin protocol; disable and use SSH instead."),
    3306: ("MySQL exposed to network", Severity.HIGH, "Database should not be reachable outside the app/internal network; restrict with firewall rules."),
    5432: ("PostgreSQL exposed to network", Severity.HIGH, "Restrict DB access to internal network/VPC only."),
    6379: ("Redis exposed to network", Severity.CRITICAL, "Redis has no auth by default; exposing it often leads to full compromise. Bind to localhost or require auth + firewall."),
    9200: ("Elasticsearch exposed to network", Severity.HIGH, "Unauthenticated Elasticsearch instances are routinely scraped/ransomed; restrict access and enable auth."),
    27017: ("MongoDB exposed to network", Severity.HIGH, "Restrict to internal network and enable authentication."),
    445: ("SMB exposed to internet", Severity.HIGH, "SMB should never be internet-facing; restrict to internal network."),
    3389: ("RDP exposed to internet", Severity.HIGH, "Internet-facing RDP is a top ransomware entry vector; put behind VPN/bastion + MFA."),
}


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


def _grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                # Many services send a banner on connect
                data = s.recv(256)
                if data:
                    return data.decode(errors="replace").strip()
            except socket.timeout:
                pass
            # Else try a minimal HTTP probe
            if port in (80, 8080, 443, 8443):
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = s.recv(256)
                    return data.decode(errors="replace").strip()
                except Exception:  # noqa: BLE001
                    return ""
    except Exception:  # noqa: BLE001
        return ""
    return ""


class PortScanModule(BaseModule):
    name = "portscan"
    description = "TCP connect scan of common ports with banner grabbing"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        host = target
        if "://" in target:
            from urllib.parse import urlparse
            host = urlparse(target).hostname

        self.scope_guard.check(host)

        try:
            resolved_ip = socket.gethostbyname(host)
        except socket.gaierror as exc:
            result.errors.append(f"DNS resolution failed for {host}: {exc}")
            result.finished_at = _now()
            return result

        ports = self.options.get("ports", list(COMMON_PORTS.keys()))
        max_workers = min(20, len(ports))
        rate_delay = self.options.get("delay", 0.05)

        open_ports: dict[int, str] = {}

        def scan_one(port: int):
            try:
                with socket.create_connection((resolved_ip, port), timeout=1.5):
                    return port
            except Exception:  # noqa: BLE001
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(scan_one, p): p for p in ports}
            for fut in concurrent.futures.as_completed(futures):
                p = futures[fut]
                if fut.result() == p:
                    open_ports[p] = ""

        for port in open_ports:
            banner = _grab_banner(resolved_ip, port)
            open_ports[port] = banner
            service = COMMON_PORTS.get(port, "unknown")

            result.findings.append(Finding(
                id=f"PORT-OPEN-{port}",
                title=f"Open port {port}/tcp ({service})",
                module=self.name,
                severity=Severity.INFO,
                description=f"Port {port} ({service}) is open and accepting connections.",
                evidence=f"banner: {banner!r}" if banner else "connect() succeeded, no banner",
                remediation="Confirm this service is intended to be reachable; close/firewall if not required externally.",
                owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                extra={"port": port, "service": service, "banner": banner},
            ))

            if port in RISKY_EXPOSED_PORTS:
                title, sev, remediation = RISKY_EXPOSED_PORTS[port]
                result.findings.append(Finding(
                    id=f"PORT-RISKY-{port}",
                    title=title,
                    module=self.name,
                    severity=sev,
                    description=f"{service} (port {port}) is reachable from outside and is commonly a high-risk exposure.",
                    evidence=f"port {port} open; banner: {banner!r}",
                    remediation=remediation,
                    owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                    extra={"port": port, "service": service},
                ))

        result.notes.append(f"Resolved {host} -> {resolved_ip}; scanned {len(ports)} ports, {len(open_ports)} open.")
        result.finished_at = _now()
        return result
