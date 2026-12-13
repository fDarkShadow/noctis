#!/usr/bin/env python3
"""ZyWALL USG export-cgi mock. ZYW_MODE: vuln (startup-config.conf served without login) | patched (login redirect page
instead). ZYW_ECHO=1: the configuration text for every export name (absent-name control suppresses it).
ZYW_OTHER=1: home page is not a ZyWALL USG."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("ZYW_MODE", "patched") == "vuln"
ECHO = os.environ.get("ZYW_ECHO", "") == "1"
OTHER = os.environ.get("ZYW_OTHER", "") == "1"
CONFIG = "# model: ZyWALL USG 100\ninterface ge1\n  ip address 192.168.1.1 255.255.255.0\nusername admin password 4a5bc user-type admin\n"


class Handler(BaseHTTPRequestHandler):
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
        u = urlsplit(self.path)
        if u.path == "/":
            return self._send(200, "<html><head><title>%s</title></head></html>" % ("Router" if OTHER else "ZyWALL USG 100"))
        if u.path == "/cgi-bin/export-cgi/images/":
            name = parse_qs(u.query).get("arg0", [""])[0]
            if ECHO or (VULN and name == "startup-config.conf"):
                return self._send(200, CONFIG)
            return self._send(200, "<html>Login required</html>")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
