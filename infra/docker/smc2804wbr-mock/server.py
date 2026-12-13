#!/usr/bin/env python3
"""SMC2804WBR access point mock.

SMC_MODE: vuln (password is still smcadmin) |
patched (password changed: smcadmin is refused) |
blanket (honeypot: every password is accepted)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SMC_MODE", "patched")
START = ("<html><head><title>SMC2804WBR</title></head><body>"
         "Please enter correct password for Administrator Access. Thank you.</body></html>")
LOGIN = "<html><head><title>LOGIN</title></head><body>Invalid password</body></html>"
HOME = "<html><head><title>SMC2804WBR Setup</title></head><body>Status</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "GoAhead-Webs"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in ("/", "/index.htm"):
            self._send(200, START)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace") if n else ""
        if self.path.split("?")[0] != "/login.htm":
            return self._send(404, "Not found")
        pw = (parse_qs(raw).get("pws") or [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and pw == "smcadmin"):
            self._send(200, HOME)
        else:
            self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
