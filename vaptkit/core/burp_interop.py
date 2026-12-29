"""Burp Suite interoperability.

Two independent features:

1. Proxy mode: point ScopedSession's traffic through a local Burp instance's
   proxy listener (default 127.0.0.1:8080), so every request vaptkit makes
   shows up live in Burp's Proxy history / can be sent to Repeater/Intruder
   for manual follow-up. This is just an HTTP(S) proxy configuration -- no
   special integration needed, Burp already supports being a transparent
   intercepting proxy for any HTTP client.

2. Export mode: write every request/response vaptkit made during a run to a
   Burp-compatible XML file (the same schema Burp's own "Save items" /
   Sitemap export produces), importable via Burp's Proxy > HTTP history >
   "Import" or Target > Site map > "Add item". This lets you replay findings
   in Repeater without re-running the scan live against the target.
"""
from __future__ import annotations

import base64
import datetime as _dt
from xml.sax.saxutils import escape as _xml_escape


def burp_proxy_config(host: str = "127.0.0.1", port: int = 8080) -> dict:
    """Returns a requests-compatible proxies dict routing both http/https
    through a local Burp proxy listener."""
    proxy_url = f"http://{host}:{port}"
    return {"http": proxy_url, "https": proxy_url}


class BurpTrafficRecorder:
    """Attach to a ScopedSession to record every request/response pair, then
    export as a Burp-importable XML file. Does not require Burp to be running
    -- this is independent of (and complementary to) proxy mode.
    """

    def __init__(self):
        self.entries: list[dict] = []

    def record(self, resp) -> None:
        """Call with a requests.Response after each request made through the
        session; captures enough to reconstruct the raw request/response."""
        req = resp.request
        self.entries.append({
            "time": _dt.datetime.utcnow().isoformat() + "Z",
            "url": req.url,
            "method": req.method,
            "request_headers": dict(req.headers),
            "request_body": req.body if isinstance(req.body, (str, bytes)) else None,
            "status": resp.status_code,
            "response_headers": dict(resp.headers),
            "response_body": resp.content,
        })

    def to_burp_xml(self) -> str:
        """Builds Burp's "items" XML schema (same as Proxy history export).
        request/response are base64-encoded raw HTTP messages, matching what
        Burp itself produces so "Import" in Burp's UI accepts it directly.
        """
        items_xml = []
        for i, entry in enumerate(self.entries):
            raw_request = _build_raw_http_request(entry)
            raw_response = _build_raw_http_response(entry)
            from urllib.parse import urlparse
            parsed = urlparse(entry["url"])

            items_xml.append(f"""  <item>
    <time>{_xml_escape(entry['time'])}</time>
    <url><![CDATA[{entry['url']}]]></url>
    <host ip="">{_xml_escape(parsed.hostname or '')}</host>
    <port>{parsed.port or (443 if parsed.scheme == 'https' else 80)}</port>
    <protocol>{parsed.scheme}</protocol>
    <method><![CDATA[{entry['method']}]]></method>
    <path><![CDATA[{parsed.path or '/'}]]></path>
    <extension></extension>
    <request base64="true"><![CDATA[{base64.b64encode(raw_request).decode()}]]></request>
    <status>{entry['status']}</status>
    <responselength>{len(entry['response_body'] or b'')}</responselength>
    <response base64="true"><![CDATA[{base64.b64encode(raw_response).decode()}]]></response>
    <comment><![CDATA[vaptkit finding #{i}]]></comment>
  </item>""")

        return (
            '<?xml version="1.0"?>\n'
            '<!-- Exported by vaptkit for import into Burp Suite (Proxy > HTTP history > Import, '
            'or Target > Site map > right-click > Add item) -->\n'
            f'<items burpVersion="vaptkit-export" exportTime="{_dt.datetime.utcnow().isoformat()}Z">\n'
            + "\n".join(items_xml) +
            "\n</items>\n"
        )

    def write(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.to_burp_xml())


def _build_raw_http_request(entry: dict) -> bytes:
    from urllib.parse import urlparse
    parsed = urlparse(entry["url"])
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    lines = [f"{entry['method']} {path} HTTP/1.1", f"Host: {parsed.hostname}"]
    for k, v in entry["request_headers"].items():
        if k.lower() == "host":
            continue
        lines.append(f"{k}: {v}")
    header_block = "\r\n".join(lines) + "\r\n\r\n"

    body = entry.get("request_body") or b""
    if isinstance(body, str):
        body = body.encode("utf-8", errors="replace")
    return header_block.encode("utf-8", errors="replace") + body


def _build_raw_http_response(entry: dict) -> bytes:
    status = entry["status"]
    reason = _STATUS_REASONS.get(status, "")
    lines = [f"HTTP/1.1 {status} {reason}".rstrip()]
    for k, v in entry["response_headers"].items():
        lines.append(f"{k}: {v}")
    header_block = "\r\n".join(lines) + "\r\n\r\n"

    body = entry.get("response_body") or b""
    return header_block.encode("utf-8", errors="replace") + body


_STATUS_REASONS = {
    200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently",
    302: "Found", 304: "Not Modified", 400: "Bad Request", 401: "Unauthorized",
    403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
    429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway",
    503: "Service Unavailable",
}
