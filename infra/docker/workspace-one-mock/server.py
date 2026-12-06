#!/usr/bin/env python3
"""VMware Workspace ONE Access mock — CVE-2022-22954 (FreeMarker SSTI in deviceUdid/deviceType).

Both modes answer /catalog-portal/ui/oauth/verify with the real HTTP 400
"auth.context.invalid" error page, which prints "device id: <deviceUdid>" and
"device type: <deviceType>". Vuln mode renders the values as FreeMarker: it evaluates
`${"freemarker.template.utility.Execute"?new()("echo <text>"+(a*b)?c)}` (the echo prints
<text><a*b>) and plain `${(a*b)?c}`. Patched mode prints the raw, HTML-escaped value.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("WORKSPACE_ONE_MODE", "patched") == "vuln"

EXEC_RE = re.compile(
    r'^\$\{"freemarker\.template\.utility\.Execute"\?new\(\)\('
    r'"echo ([^"]*)"\+\((\d+)\*(\d+)\)\?c\)\}$')
EXEC_LITERAL_RE = re.compile(
    r'^\$\{"freemarker\.template\.utility\.Execute"\?new\(\)\("echo ([^"]*)"\)\}$')
ARITH_RE = re.compile(r'^\$\{\((\d+)\*(\d+)\)\?c\}$')


def render(value):
    """FreeMarker rendering of the vulnerable error template (only the shapes used by feeds)."""
    m = EXEC_RE.match(value)
    if m:
        return m.group(1) + str(int(m.group(2)) * int(m.group(3))) + "\n"
    m = EXEC_LITERAL_RE.match(value)
    if m:
        return m.group(1) + "\n"
    m = ARITH_RE.match(value)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    return value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/catalog-portal/ui/oauth/verify":
            params = parse_qs(parsed.query, keep_blank_values=True)
            udid = params.get("deviceUdid", [""])[0]
            dtype = params.get("deviceType", [""])[0]
            if VULN_MODE:
                udid, dtype = render(udid), render(dtype)
            else:
                udid, dtype = html.escape(udid), html.escape(dtype)
            body = (
                "<!DOCTYPE html><html><head><title>VMware Workspace ONE</title></head><body>"
                '<div class="error-page"><h3>Error</h3>'
                "<p>auth.context.invalid</p>"
                "<p>Authorization context is not valid. Request details: "
                f"device id: {udid}, device type: {dtype}</p></div></body></html>"
            )
            self._send(400, body, "text/html;charset=UTF-8")
        else:
            self._send(200, '{"name":"VMware Workspace ONE"}', "text/html")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
