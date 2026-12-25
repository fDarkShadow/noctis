#!/usr/bin/env python3
"""CryptoLog mock (CVE-2025-34102): the login form.

CRYPTOLOG_MODE: vuln (the user field reaches the database, SLEEP is followed), patched (quoted), slow (every
request takes seven seconds). No database: the wait is read from the injected text.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CRYPTOLOG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if urlsplit(self.path).path != "/cryptolog/login.php":
            return self._send(404, "Not found", "text/plain")
        user = parse_qs(body).get("user", [""])[0]
        m = re.search(r"' OR \(SELECT 1 FROM \(SELECT\(SLEEP\((\d+)\)\)\)noctis\)=0#$", user)
        if MODE == "slow":
            time.sleep(7)
        elif MODE == "vuln" and m:
            time.sleep(int(m[1]))
        self._send(200, "<html><form>Invalid user</form></html>")

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_HEAD(self):
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
