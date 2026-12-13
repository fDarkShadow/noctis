#!/usr/bin/env python3
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# POLYCOM_MODE: vuln (Polycom:456 accepted), patched (default account refused),
# open (page served without credentials), echo (any credentials accepted)
MODE = os.environ.get("POLYCOM_MODE", "patched")
PAGE = "<html><body><h1>SoundPoint IP Configuration</h1><p>Phone Model: SPIP 335</p><p>Part Number: 2200-12375-001</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def version_string(self):
        return "Polycom SoundPoint IP"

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
        if self.path != "/index.htm":
            return self._send(404, "Not found")
        cred = self._cred()
        if MODE == "open" or (MODE == "echo" and cred) or (MODE == "vuln" and cred == "Polycom:456"):
            return self._send(200, PAGE)
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Polycom"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
