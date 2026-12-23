#!/usr/bin/env python3
"""eDirectory site manager mock: sitemgr/login.php?key= SQL injection.

vuln: a UNION SELECT returning a row signs in (redirect); with "where 1=0" it fails.
vuln_cookie: the UNION answers "Invalid key" like a wrong key but sets the session cookie.
patched: the key is compared literally.
block: a filter answers any UNION with its own page (200, no sign-in form).
waf: a filter answers 403 to any UNION.
other: a login page of another product.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EDIRECTORY_MODE", "patched")
BRAND = "Some Panel" if MODE == "other" else "eDirectory"
FORM = ('<html><head><title>%s - Site Manager</title></head><body>%%s<form method="post">'
        '<input name="username"><input type="password" name="password"></form></body></html>') % BRAND


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/sitemgr/login.php":
            self._send(404, "Not found")
            return
        key = parse_qs(url.query).get("key", [None])[0]
        if key is None:
            self._send(200, FORM % "")
            return
        sql = key.lower()
        bypass = sql.startswith("' union select 0,1,0,'sitemgr'") and "where 1=0" not in sql
        if "union" in sql and MODE == "waf":
            self._send(403, "Forbidden")
        elif "union" in sql and MODE == "block":
            self._send(200, "<html><body>Request blocked</body></html>")
        elif bypass and MODE in ("vuln", "other"):
            self._send(302, "", [("Location", "/sitemgr/index.php")])
        elif bypass and MODE == "vuln_cookie":
            self._send(200, FORM % "<p>Invalid key</p>", [("Set-Cookie", "sm_uid=1; path=/")])
        else:
            self._send(200, FORM % "<p>Invalid key</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
