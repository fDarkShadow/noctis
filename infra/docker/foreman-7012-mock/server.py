#!/usr/bin/env python3
# Modes: vuln (REMOTE-USER reaches Foreman: 500), patched (header removed), errors (any header value with a space is a
# 500, as a broken server would), ui-only (API external authentication off).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FOREMAN_MODE", "patched")
REFUSED = '{\n  "error": {"message":"Unable to authenticate user "}\n}\n'
ERROR = '{"status":500,"error":"Internal Server Error"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/v2/status":
            self._send(404, "{}")
        elif MODE == "vuln" and self.headers.get("REMOTE-USER"):
            self._send(500, ERROR)
        elif MODE == "errors" and any(" " in v for k, v in self.headers.items() if k.lower() not in ("host", "user-agent", "accept")):
            self._send(500, ERROR)
        else:
            self._send(401, REFUSED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
