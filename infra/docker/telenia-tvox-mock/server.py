#!/usr/bin/env python3
"""TVox manager (CVE-2026-64827). TVOX_MODE: vuln, patched, catchall (200 for every path with the suffix),
open (the script answers without any redirect), other (unrelated server)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TVOX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        login = [("Location", "/tvox/manager/html/login_admin.php")]
        base = "/tvox/manager/html/"
        if MODE == "other" or not self.path.startswith(base):
            return self._send(404, "Not Found")
        rest = self.path[len(base):]
        script, _, info = rest.partition("/")
        if MODE == "open" and script == "action_audio.php":
            return self._send(200)
        if MODE == "catchall" and info == "login_admin.php":
            return self._send(200) if script == "action_audio.php" or script.startswith("noctis") else self._send(404)
        if script != "action_audio.php":
            return self._send(404, "Not Found")
        if MODE == "vuln" and info == "login_admin.php":
            return self._send(200)
        self._send(302, headers=login)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
