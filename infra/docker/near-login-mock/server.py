#!/usr/bin/env python3
"""WordPress with (vuln) or without (patched) the Login with NEAR plugin (CVE-2026-8994).

NL_ACTION=0/1 toggles the anonymous AJAX action, NL_README sets the readme Stable tag ("none" removes it),
NL_CATCHALL=1 answers every path with the same HTML page.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("NL_MODE", "patched") == "vuln"
ACTION = os.environ.get("NL_ACTION", "1" if VULN else "0") == "1"
README = os.environ.get("NL_README", "0.3.3" if VULN else "none")
CATCHALL = os.environ.get("NL_CATCHALL", "") == "1"
ERROR = '{"isLoggedIn":false,"errorMessage":"Something goes wrong, please try again later"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if CATCHALL:
            self._send(200, "<html>Login with NEAR - welcome</html>", "text/html")
        elif self.path == "/wp-content/plugins/near-login/readme.txt" and README != "none":
            self._send(200, f"=== Login with NEAR ===\nTags: Near, login\nStable tag: {README}\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if CATCHALL:
            return self.do_GET()
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if ACTION and form.get("action") == ["loginWithNearLogin"] and "account" not in form:
            self._send(200, ERROR, "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
