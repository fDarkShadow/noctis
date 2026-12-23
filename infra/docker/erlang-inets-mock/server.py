#!/usr/bin/env python3
"""Erlang/OTP inets httpd mock with mod_auth (CVE-2026-66835, CVE-2026-73270).

Reproduces the answers of inets 9.3.2.6 (vuln) and 9.3.2.7 (patched) for one protected directory.
INETS_MODE: vuln, patched, other (same answers behind another Server header).
INETS_PROTECTED: name of the protected directory, "none" when the site has no mod_auth rule.
INETS_FS: sensitive (default) or insensitive, the case sensitivity of the served filesystem.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("INETS_MODE", "patched")
VULN = MODE == "vuln"
PROTECTED = os.environ.get("INETS_PROTECTED", "secret")
INSENSITIVE = os.environ.get("INETS_FS") == "insensitive"
SERVER = os.environ.get("INETS_SERVER") or ("inets/9.3.2.6" if VULN else "inets/9.3.2.7")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        body = body.encode()
        self.send_response_only(code)
        self.send_header("Server", "Apache/2.4.62" if MODE == "other" else SERVER)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.requestline.split(" ")[1]
        parts = [p for p in path.split("/") if p]
        first = parts[0] if parts else ""
        if not parts:
            return self._send(200, "<html><body>home</body></html>")
        # The rule is matched against the path as written: fixed releases ignore case and slashes.
        guarded = first == PROTECTED and not path.startswith("//")
        if not VULN:
            guarded = first.lower() == PROTECTED.lower()
        exists = first == PROTECTED or (INSENSITIVE and first.lower() == PROTECTED.lower())
        folder = len(parts) == 1 and not path.endswith("/") and exists
        if folder:
            # inets redirects a directory without its slash before the file is read.
            return self._send(301, "Moved", [("Location", f"/{first}/")])
        if guarded:
            return self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="s"')])
        self._send(404, "Object Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
