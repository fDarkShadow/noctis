#!/usr/bin/env python3
"""Mock for CVE-2024-21517 — reflected XSS in the OpenCart 4.0 login "redirect" parameter.

OpenCart 4.0.x catalog/controller/account/login.php: the parameter is htmlspecialchars()'d by the
request class, then urldecode()'d, then printed unescaped in a hidden field. 4.1.0.0 drops the
urldecode().

OC_MODE: vuln, patched (4.1.0.0), other (a page that is not a shop but echoes the decoded value).
OC_DIR (e.g. /shop) serves the store under a sub-directory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OC_MODE", "patched")
BASE = os.environ.get("OC_DIR", "").rstrip("/")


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
        if url.path != BASE + "/index.php" or query.get("route") != ["account/login"]:
            self._send(404, "Not found")
            return
        value = html.escape(query.get("redirect", [""])[0], quote=False).replace('"', "&quot;")
        if MODE != "patched":
            value = unquote(value)
        field = f'<input type="hidden" name="redirect" value="{value}"/>' if value else ""
        if MODE == "other":
            self._send(200, f"<html><body><form>{field}</form></body></html>")
            return
        self._send(200, "<html><head><title>Account Login</title>"
                   '<link href="catalog/view/stylesheet/stylesheet.css" rel="stylesheet"/></head><body>'
                   f'<form id="form-login" method="post">\n{field}\n</form>'
                   'Powered By <a href="https://www.opencart.com">OpenCart</a></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
