#!/usr/bin/env python3
"""SolarWinds Observability Self-Hosted login page mock (CVE-2026-28324).

SWOSH_MODE: vuln (2026.2.2), legacy (Orion Platform 2020.2.6), patched
(2026.2.3), other (another product that mentions a version).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SWOSH_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PAGES = {
        "vuln": "SolarWinds Platform 2026.2.2",
        "legacy": "Orion Platform 2020.2.6",
        "patched": "SolarWinds Platform 2026.2.3",
        "other": "Acme Platform 2024.1",
    }

    def do_GET(self):
        if self.path.split("?")[0] != "/Orion/Login.aspx":
            return self._send(404, "Not found")
        brand = "Acme" if MODE == "other" else "SolarWinds"
        self._send(200, "<html><head><title>%s</title></head><body><form id=\"aspnetForm\"></form>"
                   "<div id=\"footermark\">%s &copy; 1999-2026</div></body></html>" % (brand, self.PAGES[MODE]))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
