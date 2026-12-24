#!/usr/bin/env python3
"""Abaniact access point web server: password prompt and configuration export path."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("INABA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    server_version = "Boa/0.94.14rc21"
    sys_version = ""

    def do_GET(self):
        basic = [("WWW-Authenticate", 'Basic realm="abaniact"')]
        digest = [("WWW-Authenticate", 'Digest realm="Realtek", nonce="0", algorithm="MD5", qop="auth"')]
        if MODE == "other":
            # another Boa device with its own realm
            if self.path.startswith("/var/"):
                self._send(404, "Not found")
            else:
                self._send(401, "Unauthorized", headers=[("WWW-Authenticate", 'Basic realm="router"')])
        elif MODE == "open":
            self._send(404, "Not found")
        elif MODE == "vuln":
            if self.path.startswith("/var/abani11ac"):
                self._send(404, "Not found")
            else:
                self._send(401, "Unauthorized", headers=basic)
        else:
            self._send(401, "Unauthorized", headers=digest)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
