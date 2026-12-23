#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("THIRTYBEES_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
POWERED = "PrestaShop" if VARIANT == "other" else "thirty bees"



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def route(self):
        if self.path != "/index.php?controller=password":
            return self._send(404, "Not found")
        if self.command == "GET":
            return self._send(200, "<title>Forgot your password</title>", headers={"Powered-By": POWERED})
        if VULN:
            body = '{"hasError":true,"errors":["There is no account registered for this email address."]}'
        elif VARIANT == "throttled":
            body = '{"hasError":true,"errors":["Too many requests. Please try again later."]}'
        else:
            body = '{"hasError":false,"errors":[]}'
        self._send(200, body)

    def do_GET(self): self.route()

    def do_POST(self):
        self.data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self.route()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
