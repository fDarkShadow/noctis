#!/usr/bin/env python3
"""D-Link DNS NAS mock — /cgi-bin/info.cgi, /cgi-bin/discovery.cgi, /cgi-bin/status_mgr.cgi?cmd=cgi_get_status.

DDI_MODE:
  vuln     the three CGIs answer without a login
  patched  the CGIs redirect to a login page (404 here)
  always   every path returns all the markers (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DDI_MODE", "patched")
INFO = "Product=DNS-320\nModel=DNS-320\nVersion=2.05\n"
DISC = "<?xml version=\"1.0\"?><entry><name>dns</name><ConnectType>dhcp</ConnectType></entry>"
STAT = "<status><uptime>12345</uptime></status>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "always":
            return self._send(200, INFO + DISC + STAT)
        u = urlsplit(self.path)
        if MODE == "vuln":
            if u.path == "/cgi-bin/info.cgi":
                return self._send(200, INFO)
            if u.path == "/cgi-bin/discovery.cgi":
                return self._send(200, DISC)
            if u.path == "/cgi-bin/status_mgr.cgi" and u.query == "cmd=cgi_get_status":
                return self._send(200, STAT)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
