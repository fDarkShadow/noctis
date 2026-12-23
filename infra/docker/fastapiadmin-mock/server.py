#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FASTAPIADMIN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/v1/system/auth/auto-login/users":
            self._send(404, {"detail": "Not Found"})
        elif MODE == "vuln":
            self._send(200, {"code": 0, "msg": "获取成功", "data": [
                {"id": 1, "username": "admin", "name": "Admin", "avatar": None}]})
        else:
            self._send(401, {"code": 10401, "msg": "认证已失效", "data": None})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
