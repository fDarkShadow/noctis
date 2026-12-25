#!/usr/bin/env python3
"""Atom CMS 2.0 admin user page (CVE-2023-53975).

MOCK_MODE: noinject (vulnerable page, escaped id), echo (the query string is printed back)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ATOMCMS_MODE", "patched")
ALT = os.environ.get("MOCK_MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    COLUMNS = 7

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/admin/index.php":
            return self._send(404, "Not found")
        redirect = (("Location", "login.php"),)
        if MODE == "patched" and not ALT:
            return self._send(302, "", headers=redirect)
        qs = parse_qs(url.query)
        first = ""
        sid = qs.get("id", [""])[0]
        m = re.match(r"^' UNION SELECT (.*)-- -$", sid)
        if m and MODE == "vuln" and not ALT:
            cols = re.findall(r"CONCAT\(0x6e6f63,(\d+)\*(\d+)\)", m.group(1))
            if len(cols) == self.COLUMNS:
                first = "noc%d" % (int(cols[0][0]) * int(cols[0][1]))
        echo = sid if ALT == "echo" else ""
        self._send(302, "<html><head><title>p | AtomCMS 2.0</title></head><body>%s<h1>User Manager</h1>"
                   '<input type="text" name="first" id="first" value="%s"></body></html>' % (echo, first),
                   headers=redirect)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
