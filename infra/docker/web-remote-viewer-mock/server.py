#!/usr/bin/env python3
"""Web Remote Viewer DVR mock (HTTP 80 + HTTPS 443).

Env WRV_MODE: vuln = ADMIN:1234 opens /html/live.htm; patched = default password rejected.
WRV_FLAVOR: normal (default) | open (page served to any account, no credential check).
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("WRV_MODE", "patched") == "vuln"
FLAVOR = os.environ.get("WRV_FLAVOR", "normal")

PAGE = ('<html><head><title>Web Remote Viewer</title></head><body>'
        '<div id="lang_channelNo">Channel No.</div><div id="lang_live">Live</div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def _creds(self):
        h = self.headers.get("Authorization", "")
        if h.startswith("Basic "):
            try:
                return base64.b64decode(h[6:]).decode()
            except Exception:
                return ""
        return ""

    def do_GET(self):
        path = self.path.split("?")[0]
        if path != "/html/live.htm":
            self._send(404, "Not found", "text/plain")
        elif VULN and FLAVOR == "open":
            self._send(200, PAGE)
        elif VULN and self._creds() == "ADMIN:1234":
            self._send(200, PAGE)
        else:
            self._send(401, "Unauthorized", "text/plain", {"WWW-Authenticate": 'Basic realm="DVR"'})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
