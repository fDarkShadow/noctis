#!/usr/bin/env python3
"""ZLMediaKit HTTP API mock for CVE-2026-67827.

ZLM_MODE: vuln (default secret accepted), patched (random secret), other (catch-all JSON API
answering code 0 without ZLMediaKit's configuration).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ZLM_MODE", "patched")
SECRET = "035c73f7-bb6b-4889-a715-d9eb2d1925cc" if MODE == "vuln" else "eN2DA4ukj3ofo0ueKzBMTmfhFh6zVsle"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, data):
        body = json.dumps(data, indent="\t").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            self._json(200, {"code": 0, "data": [], "msg": "success"})
        elif url.path != "/index/api/getServerConfig":
            self._json(404, {"code": -300, "msg": "not found"})
        elif parse_qs(url.query).get("secret", [""])[0] != SECRET:
            self._json(200, {"code": -100, "msg": "Please login first"})
        else:
            self._json(200, {"code": 0, "data": [{
                "api.apiDebug": "1",
                "api.secret": SECRET,
                "ffmpeg.bin": "/usr/bin/ffmpeg",
                "ffmpeg.snap": "%s -i %s -y -f mjpeg -frames:v 1 -an %s",
            }]})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
