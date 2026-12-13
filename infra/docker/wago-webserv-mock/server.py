#!/usr/bin/env python3
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# WAGO_MODE: vuln (default accounts accepted), patched (default accounts refused),
# open (page served without credentials), echo (page served for any credentials),
# anon_only (page served only when no Authorization header is sent)
MODE = os.environ.get("WAGO_MODE", "patched")
DEFAULTS = {"admin:wago", "user:user", "guest:guest"}
PAGE = ("<html><body><table><caption>Webserver Security</caption></table>"
        "<p>Webserver and FTP User configuration</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _cred(self):
        a = self.headers.get("Authorization", "")
        if a.startswith("Basic "):
            try:
                return base64.b64decode(a[6:]).decode()
            except Exception:
                return ""
        return ""

    def do_GET(self):
        if self.path != "/webserv/cplcfg/security.ssi":
            return self._send(404, "Not found")
        if MODE in ("open", "echo"):
            return self._send(200, PAGE)
        if MODE == "anon_only":
            if not self.headers.get("Authorization"):
                return self._send(200, PAGE)
            return self._send(401, "Unauthorized")
        if MODE == "vuln" and self._cred() in DEFAULTS:
            return self._send(200, PAGE)
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="WAGO"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
