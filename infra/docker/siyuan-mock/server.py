#!/usr/bin/env python3
"""SiYuan publish-mode mock (CVE-2026-54066).

SIYUAN_MODE: vuln (3.6.5, /assets/ decodes twice) | patched (3.7.0, 404).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SIYUAN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/system/version":
            version = "3.6.5" if MODE == "vuln" else "3.7.0"
            return self._send(200, '{"code":0,"msg":"","data":"%s"}' % version, "application/json")
        once = unquote(self.path)
        if MODE == "vuln" and once.startswith("/assets/") and unquote(once) == "/assets/../../conf/conf.json":
            conf = '{\n  "logLevel": "debug",\n  "appearance": {\n    "mode": 0\n  },\n  "accessAuthCode": "mock"\n}\n'
            if self.headers.get("Range") == "bytes=0-95":
                return self._send(206, conf[:96], "application/json", [("Accept-Ranges", "bytes")])
            return self._send(200, conf, "application/json")
        return self._send(404, "", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
