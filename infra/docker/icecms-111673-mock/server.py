#!/usr/bin/env python3
"""IceCMS mock: PUT /User/updateUser with no user ID, under /api/ like the bundled front end."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("ICECMS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
JSON = "application/json"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "other":
            return self._send(200, '{"code":400,"msg":"missing id","data":null}', JSON)
        if self.command == "PUT" and self.path == "/api/User/updateUser":
            if VULN:
                return self._send(200, '{"code":400,"msg":"用户ID不能为空","data":null}', JSON + ";charset=UTF-8")
            return self._send(401, '{"code":401,"msg":"token required","data":null}', JSON)
        self._send(404, "Not found")

    do_GET = do_POST = do_PUT = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
