#!/usr/bin/env python3
"""Comet System web sensor: the /setupA.cfg settings page.

COMET_MODE:    vuln (security off) | patched (security on, 401)
COMET_VARIANT: "" | catchall (every path returns the settings page) | other (another device)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("COMET_MODE", "patched") == "vuln"
VARIANT = os.environ.get("COMET_VARIANT", "")
MENU = [("General", "General device settings"), ("SNMP", "SNMPv1 protocol and SNMP Traps"),
        ("WWW and Security", "Web server and Security configuration")]
PAGE = "<html><head><title>Web Sensor</title></head><body><h1>Settings</h1>%s</body></html>" % "".join(
    "<a><b>%s</b><span>%s</span></a>" % m for m in MENU)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "<html><title>Router</title><body>WWW and Security</body></html>")
        if VARIANT == "catchall":
            return self._send(200, PAGE)
        if self.path == "/setupA.cfg":
            return self._send(200, PAGE) if VULN else self._send(401, "Unauthorized")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
