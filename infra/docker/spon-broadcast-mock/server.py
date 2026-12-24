#!/usr/bin/env python3
"""SPON IP network broadcast mock (CVE-2024-13982).

SPON_MODE=vuln|patched|catchall|other; SPON_OS=linux|windows.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("SPON_MODE", "patched")
OS = os.environ.get("SPON_OS", "linux")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "; for 16-bit app support\n[fonts]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        title = "Intranet portal" if MODE == "other" else "SPON IP网络对讲广播系统"
        self._send(200, "<html><head><meta charset=utf-8><title>%s</title></head></html>" % title, "text/html; charset=utf-8")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/php/rj_get_token.php":
            return self._send(404, "Not found")
        url = parse_qs(data).get("jsondata[url]", [""])[0]
        content = PASSWD if OS == "linux" else WININI
        if MODE == "catchall":
            return self._send(200, content)
        wanted = "etc/passwd" if OS == "linux" else "windows/win.ini"
        if MODE in ("vuln", "other") and url.endswith(wanted):
            return self._send(200, content)
        self._send(200, '{"res":"0"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
