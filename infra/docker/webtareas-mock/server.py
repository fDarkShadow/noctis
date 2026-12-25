#!/usr/bin/env python3
"""webTareas login page and session handler (CVE-2023-53972).

MOCK_MODE: noerror (2.4 that hides the error), patch (2.4p1), echo (the cookie is printed back)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBTAREAS_MODE", "patched")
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

    def do_GET(self):
        if urlsplit(self.path).path != "/webtareas/general/login.php":
            return self._send(404, "Not found")
        version = "2.5" if MODE == "patched" else "2.4"
        if ALT == "patch":
            version = "2.4p1"
        sid = unquote(re.sub(r"^.*?webTareasSID=([^;]*).*$", r"\1", self.headers.get("Cookie", "")))
        error = ""
        m = re.search(r"\x00' AND EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+),0x7e\)\) AND '1'='1$", sid)
        if ALT == "echo":
            error = "Invalid session " + sid
        elif m and MODE == "vuln" and not ALT:
            error = "XPATH syntax error: '~%d~'(1105)" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, error + "<!DOCTYPE html>\n<!-- Powered by webTareas v%s -->\n<title>webTareas</title>"
                   '<p id="footer">Powered by webTareas v%s</p>' % (version, version))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
