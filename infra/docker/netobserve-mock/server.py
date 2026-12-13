#!/usr/bin/env python3
"""NETObserve mock (/file/ handler).

NETOBS_MODE: vuln (win.ini of C:\\WINDOWS is served to a client with the cookie login=0) |
patched (the /file/ handler asks for a login) |
blanket (honeypot: every /file/ request returns win.ini content)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("NETOBS_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "NETObserve"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith("/file/"):
            return self._send(404, "Not found")
        target = unquote(self.path[len("/file/"):]).lower()
        if MODE == "blanket":
            return self._send(200, WININI, "text/plain")
        if MODE == "vuln" and "login=0" in (self.headers.get("Cookie") or "") and target == "c:\\windows\\win.ini":
            return self._send(200, WININI, "text/plain")
        if MODE == "patched":
            return self._send(403, "<html><body>Login required</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
