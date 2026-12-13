#!/usr/bin/env python3
"""TeamPass login mock. TPW_MODE: vuln (admin/admin logs in) | patched (admin needs another password) |
acceptall (every login succeeds -> the random-password control suppresses it) | encrypted (login page has
encryptClientServer=1) | other (no TeamPass page). TPW_POST: which login script exists, main.queries.php
(default) or identify.php. TPW_TWO_COOKIES: also send a second Set-Cookie after the session
cookie (the engine keeps only the last one). TPW_DIR: install folder, default /teampass."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("TPW_MODE", "patched")
POST = "/sources/" + os.environ.get("TPW_POST", "main.queries.php")
DIR = os.environ.get("TPW_DIR", "/teampass")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "other" or p != DIR + "/index.php":
            return self._send(404, "Not found")
        enc = "1" if MODE == "encrypted" else "0"
        ck = [("Set-Cookie", "PHPSESSID=abc123def456; path=/")]
        if os.environ.get("TPW_TWO_COOKIES"):
            ck.append(("Set-Cookie", "csrf=1a2b3c; path=/"))
        self._send(200, '<html><body><input type="hidden" id="encryptClientServer" value="%s"></body></html>' % enc, ck)

    def do_POST(self):
        if urlsplit(self.path).path != DIR + POST:
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        try:
            d = json.loads((f.get("data") or ["{}"])[0])
        except Exception:
            d = {}
        ok = MODE == "acceptall" or (MODE == "vuln" and d.get("login") == "admin" and d.get("pw") == "admin")
        err = "no" if ok else "user_not_exists"
        self._send(200, json.dumps({"value": "x", "user_admin": "1", "error": err}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
