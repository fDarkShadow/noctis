#!/usr/bin/env python3
"""Mock for the Edimax router default web credential admin/1234 (CVE-2004-1791).

Feed: tests/vulnerabilities/edimax/CVE-2004-1791.yaml
The root page sits behind HTTP Basic auth. EDIMAX_MODE:
  vuln           — realm "Default: admin/1234"; admin:1234 answers 200
  vuln_redirect  — same, but a good login answers 302 -> /index.asp (BR6428n style)
  patched        — password changed, realm no longer advertises it: 401 for admin:1234
  anycred        — realm advertised but any credential is accepted (feed must stay silent)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EDIMAX_MODE", "patched")
REALM = 'Basic realm="Default: admin/1234"' if MODE != "patched" else 'Basic realm="Broadband Router"'


def _creds(header):
    if not header or not header.startswith("Basic "):
        return None
    try:
        user, sep, pw = base64.b64decode(header[6:].strip()).decode("latin1").partition(":")
    except Exception:
        return None
    return (user, pw) if sep else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ok(self):
        c = _creds(self.headers.get("Authorization"))
        if c is None:
            return False
        if MODE == "anycred":
            return True
        return MODE in ("vuln", "vuln_redirect") and c == ("admin", "1234")

    def do_GET(self):
        if not self._ok():
            return self._send(401, "<html><body>401 Unauthorized</body></html>", {"WWW-Authenticate": REALM})
        if MODE == "vuln_redirect":
            return self._send(302, "", {"Location": "/index.asp"})
        return self._send(200, "<html><head><title>Broadband Router</title></head><body>Edimax</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
