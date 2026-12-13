#!/usr/bin/env python3
"""Mock for CVE-2019-17507 — D-Link DIR-816 A1 1.06 unauthenticated management pages.

Modes (DIR816_MODE):
  vuln       /version.asp is served without a session (it only carries a
             client-side `top.location.href="/dir_login.asp"` redirect), so a
             client that ignores that line reads `var ModemVer`
  patched    /version.asp answers 302 to /dir_login.asp, no page body
  catchall   every .asp path answers 200 with the same page (false-positive guard
             for the nonexistent-page control)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DIR816_MODE", "patched")

PAGE = (
    '<html><head><script>top.location.href="/dir_login.asp";</script></head>'
    '<body><script>var ModemVer = "DIR-816_A1_FW1.06";\n'
    'var HwVer = "A1";</script></body></html>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall" and path.endswith(".asp"):
            self._send(200, PAGE)
        elif MODE == "vuln" and path == "/version.asp":
            self._send(200, PAGE)
        elif MODE == "patched" and path == "/version.asp":
            self._send(302, "", extra={"Location": "/dir_login.asp"})
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
