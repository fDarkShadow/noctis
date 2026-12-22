#!/usr/bin/env python3
"""Joomla + Astroid Framework mock (CVE-2026-21628).

ASTROID_MODE: vuln (<= 3.3.10: media actions only need the CSRF token), patched (3.3.11: administrator check),
other (Joomla without Astroid: com_ajax answers with no data). Replies copied from Joomla 5.4 + Astroid 3.3.10 / 3.3.11."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ASTROID_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    TOKEN = "0123456789abcdef0123456789abcdef"
    COOKIE = "626688fd835a621e46bcaa7f3d98bd08=e342dbc97e57a7e2b8ed66d2f14c846d"

    def do_GET(self):
        if urlsplit(self.path).path == "/administrator/index.php":
            page = '<html><form action="index.php" method="post"><input type="hidden" name="%s" value="1"></form></html>' % self.TOKEN
            return self._send(200, page, "text/html", [("Set-Cookie", self.COOKIE + "; path=/; HttpOnly"), ("Set-Cookie", "lb=node1; path=/")])
        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        form = parse_qs(self._body())
        if url.path != "/administrator/index.php" or query.get("option") != ["com_ajax"]:
            return self._send(404, "Not Found", "text/plain")
        if MODE == "other" or query.get("astroid") != ["media"]:
            return self._send(200, {"success": True, "message": None, "messages": None, "data": None})
        if form.get(self.TOKEN) != ["1"] or self.COOKIE not in self.headers.get("Cookie", ""):
            return self._send(200, {"status": "error", "code": 0, "message": "The most recent request was denied because it contained an invalid security token."})
        if MODE != "vuln":
            return self._send(200, {"status": "error", "code": 403, "message": "You are not authorized to access this page."})
        name = form.get("name", [""])[0]
        self._send(200, '{"status":"error","code":0,"message":"File\\/Folder `%s` is not exists"}' % re.sub(r"[^\w-]", "", name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
