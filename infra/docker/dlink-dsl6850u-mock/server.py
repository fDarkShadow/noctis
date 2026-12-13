#!/usr/bin/env python3
"""D-Link DSL-6850U administration mock. DSL_MODE: vuln (support:support accepted on /lainterface.html) |
patched (only a changed password) | honeypot (any login accepted -> the random-login control suppresses it)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DSL_MODE", "patched")
PAGE = ("<html><head><script src=\"util.js\"></script><script src=\"language_en.js\"></script></head><body>"
        "<a href=\"menu.html\">menu</a> TabHeader=th_setup WAN SETTINGS <option value='3G Interface'>3G</option></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/lainterface.html":
            return self._send(404, "Not found")
        auth = self.headers.get("Authorization", "")
        ok = False
        if auth.startswith("Basic "):
            try:
                cred = base64.b64decode(auth[6:]).decode()
            except Exception:
                cred = ""
            ok = MODE == "honeypot" or (MODE == "vuln" and cred == "support:support")
        if ok:
            return self._send(200, PAGE)
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="DSL-6850U"'})

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
