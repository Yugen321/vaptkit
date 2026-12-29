"""TLS/SSL configuration audit. Maps to A04:2025 - Cryptographic Failures.

Uses pure stdlib ssl/socket so it has no external dependency on sslyze or
openssl CLI being present in the environment.
"""
from __future__ import annotations

import datetime as _dt
import socket
import ssl
from urllib.parse import urlparse

from ..core.base import BaseModule
from ..core.findings import Finding, ModuleResult, Severity

OWASP_2025 = "A04:2025 - Cryptographic Failures"
OWASP_2021 = "A02:2021 - Cryptographic Failures"

WEAK_PROTOCOLS = {
    "SSLv2": ssl.PROTOCOL_TLS_CLIENT if hasattr(ssl, "PROTOCOL_TLS_CLIENT") else None,
}

# Protocols we attempt to explicitly connect with to see if the server still allows them.
LEGACY_PROTOCOL_ATTRS = [
    ("TLSv1.0", "TLSv1"),
    ("TLSv1.1", "TLSv1_1"),
]


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class TlsModule(BaseModule):
    name = "tls"
    description = "Audits TLS certificate and protocol/cipher configuration"

    def run(self, target: str) -> ModuleResult:
        started = _now()
        result = self._result(target, started)

        parsed = urlparse(target if "://" in target else f"https://{target}")
        host = parsed.hostname
        port = parsed.port or 443

        self.scope_guard.check(host)

        if parsed.scheme == "http":
            result.notes.append("Target uses plain HTTP; TLS checks skipped for this URL scheme.")
            result.finished_at = _now()
            return result

        try:
            self._check_cert(host, port, result, target)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"TLS handshake failed: {exc}")

        self._check_legacy_protocols(host, port, result, target)

        result.finished_at = _now()
        return result

    def _check_cert(self, host: str, port: int, result: ModuleResult, target: str) -> None:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher_name, tls_version, _ = ssock.cipher()

                not_after = cert.get("notAfter")
                if not_after:
                    expiry = _dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days_left = (expiry - _dt.datetime.utcnow()).days
                    if days_left < 0:
                        result.findings.append(Finding(
                            id="TLS-CERT-EXPIRED",
                            title="TLS certificate has expired",
                            module=self.name,
                            severity=Severity.CRITICAL,
                            description=f"Certificate expired on {not_after}.",
                            evidence=f"notAfter={not_after}",
                            remediation="Renew the TLS certificate immediately.",
                            owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                        ))
                    elif days_left < 14:
                        result.findings.append(Finding(
                            id="TLS-CERT-EXPIRING",
                            title="TLS certificate expires soon",
                            module=self.name,
                            severity=Severity.MEDIUM,
                            description=f"Certificate expires in {days_left} day(s) ({not_after}).",
                            evidence=f"notAfter={not_after}",
                            remediation="Renew the certificate before expiry; automate renewal (e.g. ACME/Let's Encrypt).",
                            owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                        ))

                if tls_version in ("TLSv1", "TLSv1.1"):
                    result.findings.append(Finding(
                        id="TLS-LEGACY-NEGOTIATED",
                        title=f"Server negotiated outdated protocol {tls_version}",
                        module=self.name,
                        severity=Severity.HIGH,
                        description=f"Default negotiation resulted in {tls_version}, which is deprecated.",
                        evidence=f"cipher={cipher_name}, protocol={tls_version}",
                        remediation="Disable TLS 1.0/1.1; support TLS 1.2+ only (prefer TLS 1.3).",
                        owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                    ))

                weak_cipher_markers = ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT"]
                if cipher_name and any(m in cipher_name.upper() for m in weak_cipher_markers):
                    result.findings.append(Finding(
                        id="TLS-WEAK-CIPHER",
                        title=f"Weak cipher suite negotiated: {cipher_name}",
                        module=self.name,
                        severity=Severity.HIGH,
                        description=f"The negotiated cipher '{cipher_name}' is considered weak/broken.",
                        evidence=f"cipher={cipher_name}",
                        remediation="Restrict cipher suites to modern AEAD ciphers (AES-GCM, ChaCha20-Poly1305).",
                        owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                    ))

                result.notes.append(f"Negotiated: {tls_version} / {cipher_name}")

    def _check_legacy_protocols(self, host: str, port: int, result: ModuleResult, target: str) -> None:
        """Try to explicitly force legacy protocol versions to see if the server still accepts them."""
        for label, attr in LEGACY_PROTOCOL_ATTRS:
            proto = getattr(ssl, f"PROTOCOL_{attr}", None)
            if proto is None:
                continue  # not supported by this Python build; skip rather than guess
            try:
                ctx = ssl.SSLContext(proto)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host, port), timeout=8) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        result.findings.append(Finding(
                            id=f"TLS-ALLOWS-{attr.upper()}",
                            title=f"Server accepts deprecated {label}",
                            module=self.name,
                            severity=Severity.HIGH,
                            description=f"Explicit connection using {label} succeeded.",
                            evidence=f"Forced handshake with {label} accepted by server.",
                            remediation=f"Disable {label} support at the TLS termination point.",
                            owasp_2025=OWASP_2025, owasp_2021=OWASP_2021, target=target,
                        ))
            except Exception:  # noqa: BLE001
                # Connection refused/handshake failure = protocol correctly rejected. Good.
                continue
