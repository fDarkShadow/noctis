#!/usr/bin/env python3
"""megagao production_ssm user creation (CVE-2026-31271). Modes (SSM_MODE): vuln, patched (login required), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SSM_MODE", "patched")
PREFIX = os.environ.get("SSM_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "other":
            return self._send(200, '{"status":100,"msg":"Name too long","data":null}', "application/json")
        if self.path != PREFIX + "/user/insert":
            return self._send(404, "Not found")
        if MODE != "vuln":
            self.send_response(302)
            self.send_header("Location", PREFIX + "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if len(form.get("username", [""])[0]) > 64:
            return self._send(200, '{"status":100,"msg":"\u7528\u6237\u540d\u8fc7\u957f\uff01","data":null}',
                              "application/json;charset=UTF-8")
        self._send(200, '{"status":200,"msg":"OK","data":null}', "application/json;charset=UTF-8")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
