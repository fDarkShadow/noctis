#!/usr/bin/env python3
"""Lot 696 SQL injection mock: Wecodex login forms, jVideo Kit search and the qdPM login page.

PRODUCT: shipping, library, store, jvideo, qdpm or other. APP_MODE: vuln or patched.
QUIRK: slow (every POST takes 6 s), echo (the search term is shown back).
"""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("APP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
QUIRK = os.environ.get("QUIRK", "")

ADMIN = {"shipping": "Parcel Shipping System", "library": "Library Management System"}
# The quoting each login breaks out of, as published: the SLEEP only runs inside it.
INJECTION = {
    "shipping": ("username", r'[^"]*"\) AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)noct\) AND \("a"="a'),
    "library": ("username", r'[^"]*"\) AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)noct\) AND \("a"="a'),
    "store": ("email", r'[^"]*" AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)noct\) AND "v"="v'),
}
SEARCH = (r"%' AND 1 IN \(SELECT CONVERT\(int,CHAR\(110\)\+CHAR\(116\)\+CHAR\(120\)\+"
          r"CAST\(CAST\((\d+) AS bigint\)\*(\d+) AS varchar\(20\)\)\)\) AND '%'='")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT in ADMIN and url.path == "/admin/index.php":
            return self._send(200, f'<title>{ADMIN[PRODUCT]}</title><form method="post" '
                                   'action="index.php?action=processlogin"><input name="username">'
                                   '<input type="password" name="password"></form>')
        if PRODUCT == "store" and url.path == "/index.php" and query.get("view") == ["clientaccess"]:
            return self._send(200, '<form method="post" action="index.php?action=clientaccess">'
                                   '<input type="text" name="email"><input type="password" name="password"></form>')
        if PRODUCT == "jvideo" and url.path == "/search":
            term = query.get("query", [""])[0]
            m = re.fullmatch(SEARCH, term)
            if VULN and m:
                value = f"ntx{int(m[1]) * int(m[2])}"
                return self._send(500, "<h2>Conversion failed when converting the varchar value "
                                       f"&#39;{value}&#39; to data type int.</h2>")
            shown = escape(term) if QUIRK == "echo" else ""
            return self._send(200, f"<h1>Search results</h1><p>{shown}</p>")
        if PRODUCT == "qdpm" and url.path == "/index.php/login":
            version = "9.1" if VULN else "9.2"
            return self._send(200, '<form action="/index.php/login" method="post"></form>\n<div class="footer">'
                                   f'<a href="http://qdpm.net" target="_blank">qdPM {version}</a> <br></div>')
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("utf-8", "replace")
        action = parse_qs(url.query).get("action", [""])[0]
        routed = ((PRODUCT in ADMIN and url.path == "/admin/index.php" and action == "processlogin")
                  or (PRODUCT == "store" and url.path == "/index.php" and action == "clientaccess"))
        if not routed:
            return self._send(404, "Not found")
        if QUIRK == "slow":
            time.sleep(6)
        field, pattern = INJECTION[PRODUCT]
        m = re.fullmatch(pattern, parse_qs(raw).get(field, [""])[0])
        if VULN and m:
            time.sleep(int(m[1]))
        self._send(200, "Invalid login")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
