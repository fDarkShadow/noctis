#!/usr/bin/env python3
"""REDAXO frontend mock for the structure/history temporary login (CVE-2026-117532).

REDAXO_MODE: vuln (accepts the bcrypt token of "admin" + "" + validtime) / patched (refuses it) /
signed_in (vulnerable release, "admin" currently signed in: refused) / no_plugin (history parameters ignored).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("REDAXO_MODE", "patched")
# what password_verify() accepts for "admin" . "" . "20991231235959"
FORGED = "$2y$04$A.9aMA72PE7wgyuRuQGYXuK/wROiAXxoHC5Wd5W9yHqlTIf9JM6Mm"
ERROR = "<!doctype html><title>Ooops, something went wrong!</title>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path not in ("/", "/index.php"):
            return self._send(404, "Not found")
        if MODE == "no_plugin" or "rex_history_date" not in q:
            return self._send(200, "<html><body>Home</body></html>")
        ok = (
            MODE == "vuln"
            and q.get("rex_history_login") == "admin"
            and q.get("rex_history_validtime") == "20991231235959"
            and q.get("rex_history_session") == FORGED
        )
        self._send(200 if ok else 401, "<html><body>Home</body></html>" if ok else ERROR)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
