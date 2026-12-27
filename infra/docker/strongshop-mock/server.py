#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("STRONGSHOP_MODE", "patched")

# vuln: 1.5.4 shop and back office; renamed: other application name, no footer, browser notice kept; old: a release
# before 1.3, only the /admin back office login; patched / other: another Laravel shop using the same back office
# package (no StrongShop release fixes the flaw).
FOOTER = '&copy; 2026 Shop Copyright, All Rights Reserved. Powered By <a target="_blank" href="http://www.strongshop.cn">strongshop</a>'
NOTICE = '<p data-cookie="strongshop_browserOutdated">You are using an outdated browser.</p>'
NAME = "StrongShop" if MODE == "vuln" else "OtherShop"


def route(path):
    if path == "/":
        footer = FOOTER if MODE == "vuln" else "&copy; 2026 Shop"
        notice = NOTICE if MODE in ("vuln", "renamed") else ""
        return f"<html><head><title>{NAME}</title></head><body>{notice}<footer>{footer}</footer></body></html>"
    if path == "/admin/login" and MODE == "old":
        return """<html><head><meta charset="utf-8"><title>Strongshop\u540e\u53f0\u7ba1\u7406</title></head>
<body><form action="/admin/login"><input name="username"></form></body></html>"""
    if path == "/strongadmin/login" and MODE != "old":
        return f"""<html><head><title>{NAME}</title>
<link rel="stylesheet" href="/vendor/strongadmin/css/style.css"></head>
<body><fieldset><legend>{NAME} \u540e\u53f0\u7ba1\u7406</legend></fieldset></body></html>"""
    return None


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
