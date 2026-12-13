#!/usr/bin/env python3
"""Brother HL-5370DW panel mock. BR_MODE: vuln (panel command acknowledged without login), patched (401 for post/ pages),
echo (every /printer/ page acknowledges the request -> absent-page control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("BR_MODE", "patched")
MAIN = "<HTML><HEAD><TITLE>Brother HL-5370DW series</TITLE></HEAD><BODY>Status</BODY></HTML>"
ACK = "<HTML><BODY>Request : PRTCONFIG acknowledged</BODY></HTML>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p == "/printer/main.html":
            return self._send(200, MAIN)
        if p.startswith("/printer/post/"):
            if MODE == "echo":
                return self._send(200, ACK)
            if MODE == "vuln" and p == "/printer/post/panel.html":
                return self._send(200, ACK)
            if MODE == "patched":
                return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="BRW"'})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
