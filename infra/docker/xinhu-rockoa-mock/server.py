#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("XINHU_MODE", "patched")

# vuln: 2.6.3; latest: 2.7.6; patched: a later release; other: another product whose footer carries a version.
VERSION = {"vuln": "2.6.3", "latest": "2.7.6", "patched": "2.8.0", "other": "2.6.3"}.get(MODE, "2.8.0")


def route(path):
    if path != "/?m=login":
        return None
    script = "webmain/login/loginscript.js" if MODE != "other" else "js/login.js"
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><title>\u4fe1\u547c\u534f\u540c\u529e\u516c\u7cfb\u7edf</title>
<script type="text/javascript" src="{script}"></script></head><body>
<div align="center">
		Copyright &copy;2026 \u4fe1\u547c\u534f\u540c\u529e\u516c\u7cfb\u7edfv{VERSION} &nbsp; - &nbsp;
		\u7248\u6743\u6240\u6709\uff1a<a href="http://www.rockoa.com/" target="_blank">\u4fe1\u547c\u5f00\u53d1\u56e2\u961f</a>
</div></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", location=None):
        data = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        page = route(self.path)
        if page is None:
            self._send(404, "Not found")
        else:
            self._send(200, page)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
