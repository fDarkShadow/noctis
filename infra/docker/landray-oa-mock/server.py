#!/usr/bin/env python3
"""Landray OA wechatLoginHelper.do (CVE-2024-58352). LANDRAY_MODE: vuln (the uid reaches the
query), patched (bound parameter) or echo (a page that reflects the body)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LANDRAY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path != "/third/wechat/wechatLoginHelper.do":
            return self._send(404, "Not found")
        uid = parse_qs(body).get("uid", [""])[0]
        if MODE == "echo":
            return self._send(200, unquote(body))
        found = re.search(r"updatexml\(1,concat\('~noctis',(\d+)\*(\d+),'~'\),1\)", uid)
        if MODE == "vuln" and found:
            value = int(found.group(1)) * int(found.group(2))
            return self._send(500, f"java.sql.SQLException: XPATH syntax error: '~noctis{value}~'")
        self._send(200, "<html><body>ok</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
