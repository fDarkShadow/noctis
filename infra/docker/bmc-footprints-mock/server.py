#!/usr/bin/env python3
"""BMC FootPrints login filter (CVE-2025-71257): login redirect and password reset token."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("FOOTPRINTS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("FOOTPRINTS_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        base = "/footprints/servicedesk/"
        login = [("Location", "http://footprints:8080" + base + "login.html")]
        if VARIANT == "other" or not self.path.startswith(base):
            self._send(404, "Not found")
        elif self.path == base + "passwordreset/request/":
            cookies = [] if VARIANT == "no_token" else [("Set-Cookie", "SEC_TOKEN=b0c7-tok&en1&xyz; Path=%s; HttpOnly" % base)]
            self._send(404, "Not found", headers=[("Set-Cookie", "JSESSIONID=A1B2; Path=/footprints/")] + cookies
                       if VARIANT != "cookie_order" else cookies + [("Set-Cookie", "JSESSIONID=A1B2; Path=/footprints/")])
        elif VULN and "SEC_TOKEN=b0c7-tok&en1&xyz" in self.headers.get("Cookie", ""):
            self._send(404, "Not found")
        else:
            self._send(302, "", headers=login)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
