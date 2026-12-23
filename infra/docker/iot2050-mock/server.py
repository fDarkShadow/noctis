#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IOT2050_MODE", "patched")
BOARD = {"vuln": "IOT2050", "vuln_sm": "IOT2050 SM", "other": "Raspberry Pi"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/settings":
            return self._send(404, "Not found", "text/plain")
        if MODE == "patched":
            return self._send(404, "Not found", "text/plain")
        board = BOARD.get(MODE, "")
        self._send(200, '{"httpNodeRoot":"/","version":"4.1.12","mraaGpioLedBoardType":"%s","mraaGpioLedMraaVersion":"2.2.0"}' % board)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
