#!/usr/bin/env python3
"""OpenKilda UI mock (CVE-2025-54992).

KILDA_MODE: vuln (parses the DOCTYPE and fetches its DTD) / patched (redirects the request without a login) /
strict (refuses the DOCTYPE) / other (another product).
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KILDA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE != "other" and self.path == "/openkilda/login":
            self._send(200, '<html><head><title>OPEN KILDA</title></head><body><form action="authenticate">'
                            '<input name="username"><input name="password"></form></body></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        cookie = self.headers.get("Cookie") or ""
        token = self.headers.get("X-XSRF-TOKEN") or "none"
        if MODE == "other" or self.path != "/openkilda/api/samlconfig" or "XSRF-TOKEN=" + token not in cookie:
            self._send(404, "Not found")
        elif MODE == "patched":
            self._send(302, "", headers=[("Location", "/openkilda/401")])
        elif MODE == "strict" or "<!DOCTYPE" not in body:
            self._send(422, '{"error-message":"Metadata file is invalid"}', "application/json")
        else:
            dtd = re.search(r'<!DOCTYPE \w+ SYSTEM "([^"]+)"', body)
            if dtd:
                try:
                    urllib.request.urlopen(dtd.group(1), timeout=5).read()
                except OSError:
                    pass
            self._send(422, '{"error-message":"Entity Id must be same as Metadata Entity Id"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
