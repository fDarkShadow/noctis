#!/usr/bin/env python3
"""QiAnXin TianQing rptsvr/upload (CVE-2024-13984).

TIANQING_MODE: vuln, patched (traversal refused), other (not TianQing).
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TIANQING_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    files = {}

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            if MODE == "other":
                return self._send(200, "<html>Welcome</html>")
            return self._send(200, '<script>var cfg = {"appid":"skylar6"};</script>')
        src = self.files.get(path)
        if src is None:
            return self._send(404, "Not found")
        m = re.search(r"echo \"NOCTIS\"\.\((\d+)\*(\d+)\)\.\"END\"", src)
        if "unlink(__FILE__)" in src:
            del self.files[path]
        self._send(200, "NOCTIS%dEND" % (int(m[1]) * int(m[2])) if m else "")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        m = re.search(r'name="uploadfile"; filename="\.\./\.\./\.\./(application/api/controllers/[\w.]+)"\r\n.*?\r\n\r\n(.*?)\r\n--', body, re.S)
        if self.path != "/rptsvr/upload" or MODE == "patched" or not m or "skylar_report" not in body:
            return self._send(403, "refused")
        self.files["/" + m[1]] = m[2]
        self._send(200, "ok")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
