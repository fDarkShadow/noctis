#!/usr/bin/env python3
"""NEXXT router web interface mock (admin:language cookie authentication bypass).

NEXXT_MODE: vuln (the cookie admin:language=en opens /advance.asp) | patched (a session is required) |
blanket (honeypot: /advance.asp is served to everybody, every /web/*.cgi POST answers success) |
refuse (um_open_telnet.cgi answers 200 with a failure naming success).
POST /web/um_open_telnet.cgi (CVE-2025-52376): accepted without a session in vuln mode only.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NEXXT_MODE", "patched")
LOGIN = "<html><head><title>LOGIN</title><title>NEXXT Wireless Router</title></head><body>login</body></html>"
ADVANCE = '<html><body><script>Butterlate.setTextDomain("system_tool");</script>admin</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        cookie = self.headers.get("Cookie") or ""
        if path == "/login.asp":
            self._send(200, LOGIN)
        elif path == "/advance.asp":
            if MODE == "blanket" or (MODE == "vuln" and "admin:language=en" in cookie):
                self._send(200, ADVANCE)
            else:
                self._send(302, "", [("Location", "/login.asp")])
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = urlsplit(self.path).path
        if path.startswith("/web/") and path.endswith(".cgi"):
            if MODE == "refuse" and path == "/web/um_open_telnet.cgi":
                return self._send(200, '{"success":false,"error":"login required"}')
            if MODE == "blanket" or (MODE == "vuln" and path == "/web/um_open_telnet.cgi"):
                return self._send(200, "success")
            if MODE == "patched" and path == "/web/um_open_telnet.cgi":
                return self._send(302, "", [("Location", "/login.asp")])
            return self._send(404, "<html><body>Not Found</body></html>")
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
