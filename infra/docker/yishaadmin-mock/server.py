#!/usr/bin/env python3
"""YiShaAdmin login page, File/DeleteFile and File/DownloadFile. Modes (YISHA_MODE): vuln (3.1, no authorization filter),
patched (redirects to the login page), other (an unrelated site answering the same JSON), echo (every download
returns passwd). Nothing is ever deleted."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("YISHA_MODE", "patched")
LOGIN = ("<html><head><title>YiShaAdmin</title><script src='/admin/yisha/js/yisha.min.js?v=1'></script></head>"
         "<body><script>var url = '/admin/Home/LoginJson';</script></body></html>")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
DOWNLOADS = ("../../../../../../etc/passwd",)
NOT_FOUND = '{"Total":0,"Data":null,"Tag":1,"Message":"文件不存在","Description":null}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/admin/Home/Login", "/Home/Login"):
            return self._send(200, LOGIN if MODE != "other" else "<html><title>Login</title></html>")
        url = urlparse(self.path)
        if url.path in ("/admin/File/DownloadFile", "/File/DownloadFile"):
            path = parse_qs(url.query).get("filePath", [""])[0]
            if MODE == "echo" or (MODE == "vuln" and path in DOWNLOADS):
                return self._send(200, PASSWD, "application/octet-stream")
            return self._send(302, "", location="/admin/Home/Error")
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path not in ("/admin/File/DeleteFile", "/File/DeleteFile"):
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(302, "", location="/admin/Home/Login")
        self._send(200, NOT_FOUND, "application/json; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
