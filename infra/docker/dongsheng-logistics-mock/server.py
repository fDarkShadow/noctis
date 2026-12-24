#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("DONGSHENG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        if ct: self.send_header("Content-Type", ct)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            script = "other.js" if MODE == "other" else "dhtmlxcombo_whp.js"
            self._send(200, '<html><head><script src="/Scripts/%s"></script></head><body>login</body></html>' % script)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ok = (self.path == "/CommMng/Print/UploadMailFile" and b'name="LoadFile"' in body
              and MODE in ("vuln", "other"))
        reply = '{"success":true,"msg":"上传成功"}' if ok else '{"success":false,"msg":"文件类型不允许"}'
        self._send(200, reply, ct="application/json; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
