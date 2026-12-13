#!/usr/bin/env python3
"""LightNEasy 2.x mock — login page of LightNEasy.php carrying the version marker.

LIGHTNEASY_MODE:
  vuln_nodb  — "no database" 2.2.1 (affected)
  vuln_sqlite — SQLite 2.2.2 (affected)
  patched    — SQLite 2.2.3-style fixed build (comment fields escaped)
  other      — "no database" 2.2.2: not affected (flat build fixed in 2.2.2)
LIGHTNEASY_DIR: install directory ("" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LIGHTNEASY_MODE", "patched")
DIR = os.environ.get("LIGHTNEASY_DIR", "/lne")
FLAVOR, VER = {
    "vuln_nodb": ("no database", "2.2.1"),
    "vuln_sqlite": ("SQLite", "2.2.2"),
    "other": ("no database", "2.2.2"),
}.get(MODE, ("SQLite", "2.2.3"))

PAGE = """<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"><head>
<title>LightNEasy - Login</title>
<meta name='generator' content='LightNEasy {flavor} {ver}' />
<link rel='stylesheet' type='text/css' href='css/lightneasy.css' />
</head><body>
<div id="menu"><ul><li><a href="LightNEasy.php?page=index">Home</a></li></ul></div>
<div id="content"><form method="post" action="?do=login">
<input name="handle" type="text" /><input name="password" type="password" />
<input type="submit" name="aaa" value="Login" /></form></div>
<div id="footer">Copyright 2009 - <a href="http://lightneasy.org">LightNEasy {flavor} {ver}</a></div>
</body></html>"""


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

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == DIR + "/LightNEasy.php":
            self._send(200, PAGE.format(flavor=FLAVOR, ver=VER))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
