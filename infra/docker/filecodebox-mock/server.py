#!/usr/bin/env python3
"""FileCodeBox mock for CVE-2026-64619.

vuln    : wrong codes are counted per X-Real-IP / X-Forwarded-For value
patched : headers ignored, counted per socket address
split   : headers ignored, two counters picked at random (several workers)
other   : another application answering 200 to everything
"""
import json
import os
import random
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FILECODEBOX_MODE", "patched")
LIMIT = 10
WINDOW = 3
HITS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._send(200, {"code": 404, "detail": "ok"})
        if self.path == "/":
            return self._send(200, {"code": 200, "detail": {"name": "FileCodeBox", "uploadSize": 10485760,
                                                             "expireStyle": ["day"], "openUpload": 1}})
        if self.path != "/share/select/":
            return self._send(404, {"detail": "Not Found"})
        ip = self.client_address[0]
        if MODE == "vuln":
            ip = self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For") or ip
        if MODE == "split":
            ip = (ip, random.randrange(2))
        count, last = HITS.get(ip, (0, 0.0))
        if time.monotonic() - last > WINDOW:
            count = 0
        if count >= LIMIT:
            return self._send(423, {"detail": "请求次数过多，请稍后再试"})
        HITS[ip] = (count + 1, time.monotonic())
        self._send(200, {"code": 404, "message": "ok", "detail": "文件不存在"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
