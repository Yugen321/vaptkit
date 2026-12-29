"""Module registry — single source of truth for what `vaptkit list-modules` and `full` run."""
from .headers import HeadersModule
from .tls import TlsModule
from .portscan import PortScanModule
from .fingerprint import FingerprintModule
from .cve import CveModule
from .misconfig import MisconfigModule
from .injection import InjectionModule
from .subdomain import SubdomainModule
from .owasp_a01 import OwaspA01Module
from .owasp_a06 import OwaspA06Module
from .owasp_a07 import OwaspA07Module
from .owasp_a08 import OwaspA08Module
from .owasp_a09 import OwaspA09Module
from .owasp_a10 import OwaspA10Module
from ..exploit.sqli import SqliExploitModule
from ..exploit.xss import XssExploitModule
from ..exploit.cmdi import CmdiExploitModule
from ..exploit.upload_csrf import UploadExploitModule, CsrfExploitModule
from ..exploit.api_security import ApiSecurityModule
from ..exploit.llm_security import LlmSecurityModule

# name -> class. Order here = order modules run in `full` mode.
REGISTRY = {
    "subdomain": SubdomainModule,
    "portscan": PortScanModule,
    "fingerprint": FingerprintModule,
    "cve": CveModule,
    "headers": HeadersModule,
    "tls": TlsModule,
    "misconfig": MisconfigModule,
    "injection": InjectionModule,
    "owasp-a01": OwaspA01Module,
    "owasp-a06": OwaspA06Module,
    "owasp-a07": OwaspA07Module,
    "owasp-a08": OwaspA08Module,
    "owasp-a09": OwaspA09Module,
    "owasp-a10": OwaspA10Module,
    "exploit-sqli": SqliExploitModule,
    "exploit-xss": XssExploitModule,
    "exploit-cmdi": CmdiExploitModule,
    "exploit-upload": UploadExploitModule,
    "exploit-csrf": CsrfExploitModule,
    "exploit-api": ApiSecurityModule,
    "exploit-llm": LlmSecurityModule,
}

# Exploitation modules are opt-in only: they are noisier, more intrusive
# (multiple payload attempts per parameter, including timing-based probes),
# and confirm real exploitation rather than just flagging a suspicious
# signal. They are intentionally excluded from the default `full` run --
# invoke them explicitly with `vaptkit run exploit-sqli ...` or
# `vaptkit full ... --modules ...,exploit-sqli,exploit-xss,exploit-cmdi`.
EXPLOIT_MODULES = {"exploit-sqli", "exploit-xss", "exploit-cmdi", "exploit-upload", "exploit-csrf", "exploit-api", "exploit-llm"}

# OWASP categories fully covered by core/recon modules rather than a dedicated
# owasp-aXX module (avoids duplicating logic): A02 <- headers/misconfig/subdomain,
# A03 <- fingerprint/cve, A04 <- tls, A05 <- injection.
OWASP_COVERED_BY = {
    "A01:2025": ["owasp-a01"],
    "A02:2025": ["headers", "misconfig", "subdomain", "portscan"],
    "A03:2025": ["fingerprint", "cve"],
    "A04:2025": ["tls"],
    "A05:2025": ["injection"],
    "A06:2025": ["owasp-a06"],
    "A07:2025": ["owasp-a07", "headers"],
    "A08:2025": ["owasp-a08"],
    "A09:2025": ["owasp-a09"],
    "A10:2025": ["owasp-a10", "misconfig"],
}
