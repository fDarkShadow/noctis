#!/usr/bin/env python3
"""Logitime WebClock login page mock. WEBCLOCK_MODE: vuln, patched, other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WEBCLOCK_MODE", "patched")
VERSION = {"vuln": "5.41.2", "patched": "5.44.0"}.get(MODE, "5.41.2")
TITLE = "WebClock®.NET" if MODE != "other" else "Attendance portal"

PAGE = f"""<!DOCTYPE html>
<html><head><title>
	{TITLE}
</title>
<script src="/Scripts/jquery-3.4.1.min.js"></script></head>
<body><form method="post" action="./Default.aspx">
<input name="user" type="text"><input name="pass" type="password">
<span class="version">{VERSION}</span>
</form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = (200, PAGE) if self.path == "/" else (404, "Not found")
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
