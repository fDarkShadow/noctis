#!/usr/bin/env python3
"""TRENDnet TE100-P1U print server web interface mock.

TRENDNET_PS_MODE: vuln (StsSys.htm and Network.htm served without a login) |
patched (StsSys.htm public, Network.htm asks for HTTP Basic auth) |
blanket (honeypot: every path answers the network page)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TRENDNET_PS_MODE", "patched")
STATUS = "<html><body><table><tr><td>>TRENDNET</td></tr><tr><td>>Printer</td><td>USB Printer</td></tr></table></body></html>"
NETWORK = ("<html><body><table><tr><td>>TRENDNET</td></tr><tr><td>IP Address<</td><td>192.168.0.10</td></tr>"
           "<tr><td>DNS Server Address<</td><td>192.168.0.1</td></tr></table></body></html>")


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
        if MODE == "blanket":
            self._send(200, STATUS + NETWORK)
        elif path == "/StsSys.htm":
            self._send(200, STATUS)
        elif path == "/Network.htm":
            if MODE == "vuln":
                self._send(200, NETWORK)
            else:
                self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="TRENDnet"')])
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
