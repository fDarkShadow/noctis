#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BISHENG_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v1/env" and MODE != "other":
            self._send(200, '{"status_code":200,"status_message":"SUCCESS","data":{"env":"dev","uns_support":["pdf"],"version":"2.6.0-fix"}}')
        else:
            self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/v2/workflow/invoke":
            self._send(404, '{"detail":"Not Found"}')
        elif MODE == "patched":
            self._send(401, '{"status_code":26001,"status_message":"Missing or malformed API credential"}')
        elif MODE == "unconfigured":
            self._send(200, '{"status_code":500,"status_message":"not founddefault_operator"}')
        else:
            self._send(200, '{"status_code":404,"status_message":"This resource does not exist"}')

if __name__ == "__main__":
    serve(Handler, HTTPServer)
