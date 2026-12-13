#!/usr/bin/env python3
"""TELES VoIP gateway default web credentials mock (no CVE).

TELES_MODE:
  vuln      /cgi/index_igate.cgi (one of the four known pages) requires Basic auth, Server: TELES AG;
            teles-admin:tcs-admin gets 200.
  patched   same pages, default password rejected (401).
  anyauth   accepts any credentials (honeypot / broken auth) — the feed must stay silent.
  noserver  vulnerable behaviour but another Server header — the feed must stay silent.
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TELES_MODE", "patched")
PAGES = {"/cgi/index_igate.cgi"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Apache" if MODE == "noserver" else "TELES AG")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path not in PAGES:
            self._send(404, "<html>Not Found</html>")
            return
        auth = self.headers.get("Authorization", "")
        ok = False
        if auth.startswith("Basic "):
            try:
                cred = base64.b64decode(auth[6:]).decode()
            except Exception:
                cred = ""
            ok = MODE == "anyauth" or (MODE in ("vuln", "noserver") and cred == "teles-admin:tcs-admin")
        if ok:
            self._send(200, "<html><body>TELES iGate administration</body></html>")
        else:
            self._send(401, "<html>Unauthorized</html>", {"WWW-Authenticate": 'Basic realm="TELES"'})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
