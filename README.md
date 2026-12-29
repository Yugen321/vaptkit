# vaptkit

Modular VAPT (Vulnerability Assessment & Penetration Testing) recon/scanning
toolkit, mapped to the **OWASP Top 10:2025**. Run any module individually or
run the full suite for a combined HTML + JSON report.

## ⚠️ Authorized use only

This tool **refuses to run** against any target unless you explicitly declare
it in scope. Both of these are required for every scan:

1. A scope file (`scope.yaml`) with `authorized: true` and the target listed
   under `allowed_hosts`.
2. The `--confirm-authorized` CLI flag.

There is no bypass. Only point this at systems you own, or have a signed
pentest engagement / written authorization for, or a designated lab/training
target (OWASP Juice Shop, DVWA, your own test environment, etc). Running
active scans against systems without authorization is illegal in most
jurisdictions regardless of intent.

This toolkit automates the **recon and scanning layer** of a VAPT. It does
not replace manual exploitation, business-logic testing, or a qualified
human assessor's judgment — see "Limitations" below.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Quick start

```bash
# 1. Create a scope file and edit it
vaptkit init-scope scope.yaml
#    - set authorized: true
#    - list the exact hosts/domains/CIDRs you're authorized to test

# 2. Run one module
vaptkit run headers https://your-authorized-target.example --confirm-authorized

# 3. Or run everything and get a combined report
vaptkit full https://your-authorized-target.example --confirm-authorized \
  --json-out reports/report.json --html-out reports/report.html
```

List all modules and their OWASP Top 10:2025 mapping:

```bash
vaptkit list-modules
```

## Modules

| Module | What it checks |
|---|---|
| `subdomain` | DNS-based subdomain enumeration (built-in wordlist) |
| `portscan` | TCP connect scan of common ports + banner grab |
| `fingerprint` | Server/framework/library version detection |
| `cve` | NVD lookup against fingerprinted software (see caveat below) |
| `headers` | Security headers, cookie flags (Secure/HttpOnly/SameSite) |
| `tls` | Certificate validity, protocol/cipher strength |
| `misconfig` | Exposed `.git`/`.env`/backups, directory listing, verbose errors |
| `injection` | Non-destructive reflected XSS / error-based SQLi / cmdi probes |
| `owasp-a01` | Broken Access Control: admin paths, IDOR heuristic, SSRF |
| `owasp-a06` | Insecure Design: rate-limiting heuristic (manual review still required) |
| `owasp-a07` | Authentication Failures: lockout, username enumeration |
| `owasp-a08` | Software/Data Integrity: missing SRI, mixed content |
| `owasp-a09` | Logging & Alerting: always flags as "requires manual review" — not externally testable |
| `owasp-a10` | Mishandling of Exceptional Conditions: oversized input, malformed body handling |

### OWASP Top 10:2025 coverage

| Category | Covered by |
|---|---|
| A01 Broken Access Control (incl. SSRF) | `owasp-a01` |
| A02 Security Misconfiguration | `headers`, `misconfig`, `subdomain`, `portscan` |
| A03 Software Supply Chain Failures | `fingerprint`, `cve` |
| A04 Cryptographic Failures | `tls` |
| A05 Injection | `injection` |
| A06 Insecure Design | `owasp-a06` (heuristic only) |
| A07 Authentication Failures | `owasp-a07`, `headers` |
| A08 Software or Data Integrity Failures | `owasp-a08` |
| A09 Security Logging & Alerting Failures | `owasp-a09` (not externally verifiable) |
| A10 Mishandling of Exceptional Conditions | `owasp-a10`, `misconfig` |

## Safety design

- **Scope enforcement** (`vaptkit/core/scope.py`): every module checks every
  URL/host against `allowed_hosts` before sending a request. Wildcards
  (`*.example.com`) and CIDRs are supported. `excluded_hosts` always wins.
- **Rate limiting**: all HTTP traffic goes through `ScopedSession`, which
  enforces `max_requests_per_second` from the scope file.
- **Non-destructive payloads only**: injection probes detect reflection/error
  strings; they never attempt to write, delete, or exfiltrate data.
- **SPA/catch-all false-positive guard** (`vaptkit/core/baseline.py`): before
  checking a list of candidate paths, each module fingerprints the server's
  response to a guaranteed-nonexistent path. Many apps (SPAs, custom error
  pages) return HTTP 200 for every path — without this baseline check, every
  candidate path would be wrongly reported as "found."

## Limitations (read before trusting a "no findings" result)

- **Static HTML only**: `injection`, `owasp-a07`, and `owasp-a08` parse the
  raw HTML response. Single-page apps (React/Angular/Vue) that render forms
  and scripts client-side via JavaScript won't show those elements in the
  initial response, so these modules may under-report on SPAs. Point them
  directly at server-rendered pages/API endpoints where possible.
- **CVE matching is keyword-based, not CPE-indexed**: NVD's `keywordSearch`
  cannot reliably match on "product + version" together, so the `cve` module
  queries by product name only, then tries to narrow by version using each
  CVE's CPE range data *when NVD provides it*. Findings are labeled
  `version not confirmed` unless a CPE range explicitly matches — treat those
  as leads, not confirmed vulnerabilities.
- **A06 (Insecure Design) and A09 (Logging & Alerting)** are fundamentally
  hard or impossible to verify from outside the application. The tool is
  explicit about this in its output rather than fabricating a clean result.
- **IDOR and SSRF findings are heuristic** (behavioral/timing signals), not
  confirmed exploits — manually verify with two distinct authenticated
  sessions (IDOR) or an out-of-band listener (SSRF).
- This is the automated layer of a VAPT. Business-logic flaws, chained
  attack paths, and anything requiring human judgment are out of scope for
  this tool by design.

## Development

```bash
pip install -e . pytest
pytest tests/ -v
```
