#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NFD_MODE", "patched")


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
        if MODE == "vuln" and self.path.startswith("/v2/randomAuth?"):
            self._send(200, {"code": 200, "msg": "success", "success": True,
                             "data": {"encryptedAuth": None}})
        else:
            self._send(500, {"code": 500, "msg": "unknown parser type 'v2'", "success": False, "data": None})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
