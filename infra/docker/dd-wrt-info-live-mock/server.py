#!/usr/bin/env python3
"""DD-WRT /Info.live.htm mock (no CVE).

GET <dir>/Info.live.htm   unauthenticated status page in the {key::value} format of the firmware

DDW_MODE:
  vuln     the page carries the LAN/WAN status keys
  patched  the page is refused (401)
  echo     honeypot: every path prints the same status page
DDW_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DDW_MODE", "patched")
DIR = os.environ.get("DDW_DIR", "")
PAGE = "{lan_mac::02:00:00:00:00:01}\n{wan_mac::02:00:00:00:00:02}\n{lan_ip::192.168.1.1}\n{lan_proto::dhcp}\n"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == DIR + "/Info.live.htm":
            if MODE == "vuln":
                return self._send(200, PAGE)
            return self._send(401, "Unauthorized")
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
