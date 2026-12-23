#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("SOGO_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "<html><title>Portal</title><p>Version 5.0.1</p></html>")
        if self.path != "/SOGo/":
            return self._send(302, "", headers={"Location": "/SOGo/"})
        head = '<html><title sg-default="SOGo">SOGo</title><link rev="made" href="mailto:support@sogo.nu" />'
        if "Mozilla" not in self.headers.get("User-Agent", ""):
            return self._send(200, head + "<p>Your browser version is currently not supported.</p></html>")
        version = "5.12.12" if MODE == "vuln" else "5.12.13"
        if VARIANT == "before-feature":
            version = "5.7.1"
        self._send(200, head + '<script id="aboutBox.html" type="text/ng-template">\n<md-dialog>\n'
                   '<p><a href="http://sogo.nu/" target="_new">sogo.nu</a></p>\n'
                   '<p>Version %s (202610010000)</p>\n</md-dialog></script></html>' % version)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
