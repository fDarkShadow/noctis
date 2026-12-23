#!/usr/bin/env python3
"""Mock of CodeAstro Simple Attendance Management System 1.0 (CVE-2026-37749).

CODEASTRO_MODE: vuln, patched (prepared statement, no delay), slow (every login delayed),
other (not the product). CODEASTRO_DIR: install directory.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("CODEASTRO_MODE", "patched")


ROOT = os.environ.get("CODEASTRO_DIR", "")
PAGE = ("<html><head><title>Attendance Management System</title></head><body><h3>Login Panel</h3>"
        '<form method="post"><input name="username"><input type="password" name="password">'
        '<input type="radio" name="type" value="admin"><input type="submit" name="login" value="Login">'
        "</form></body></html>")


def pause(payload):
    """Delay like the database would: by the SLEEP() of an injected payload."""
    m = re.search(r"SLEEP\((\d+)\)", payload)
    if MODE == "slow":
        time.sleep(5)
    elif MODE in ("vuln", "patched_only") and m:
        time.sleep(min(int(m.group(1)), 6))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><title>Library</title></html>")
        if urlsplit(self.path).path == ROOT + "/index.php":
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        if urlsplit(self.path).path != ROOT + "/index.php" or MODE == "other":
            return self._send(404, "Not found")
        pause(parse_qs(body).get("username", [""])[0])
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
