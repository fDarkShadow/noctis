#!/usr/bin/env python3
"""Legacy Home Assistant frontend mock (HTTP 80 + HTTPS 443).

Env HASS_MODE: vuln = /states serves the frontend with window.noAuth = true; patched = noAuth false.
HASS_FLAVOR: normal (default) | echo (every path answers the noAuth page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("HASS_MODE", "patched") == "vuln"
FLAVOR = os.environ.get("HASS_FLAVOR", "normal")


def page(no_auth):
    return ("<!doctype html>\n<html><head><title>Home Assistant</title>\n<script>\n"
            "window.noAuth = '%s';\nwindow.hassUrl = '';\n</script></head>\n"
            "<body><home-assistant></home-assistant></body></html>\n" % ("1" if no_auth else "0"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VULN and FLAVOR == "echo":
            self._send(200, page(True))
        elif path == "/states":
            self._send(200, page(VULN))
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
