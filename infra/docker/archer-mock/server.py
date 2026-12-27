#!/usr/bin/env python3
"""Archer login page. ARCHER_VERSION: build announced by the static assets. LAB_MODE: root | subdir | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("ARCHER_VERSION") or (
    "6.14.00200.10021" if os.environ.get("ARCHER_MODE") == "vuln" else "6.14.00202.10024")
LAB = os.environ.get("LAB_MODE", "root")
PATH = "/rsaarcher/default.aspx" if LAB == "subdir" else "/default.aspx"

PAGE = """<!DOCTYPE html><html><head><title>Subscriber Log On</title>
<link type="text/css" rel="stylesheet" href="Shared/Styles/Logon.css?ArcherVersion={v}">
<script type="text/javascript" src="Shared/Scripts/Login.js?ArcherVersion={v}"></script></head>
<body><div class="Logo">Archer</div><script>Sys.Application.add_init(function(){{$create(ArcherTech.UI.UserLogin);}});</script>
<div class="Copyright" style="display:none">Powered by the Archer Platform</div></body></html>"""

# Another application that happens to use the same query parameter and page title.
OTHER = """<html><head><title>Subscriber Log On</title><script src="app.js?ArcherVersion={v}"></script></head>
<body><h1>Member area</h1></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.lower() == PATH:
            code, body = 200, (OTHER if LAB == "other" else PAGE).format(v=VERSION)
        else:
            code, body = 404, "Not found"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
