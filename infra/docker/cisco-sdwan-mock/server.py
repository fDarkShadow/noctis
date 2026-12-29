#!/usr/bin/env python3
"""Cisco Catalyst SD-WAN Manager about document.

SDWAN_MODE: vuln (affected release), patched (fixed release), other (another product with an
about document), auth (affected release, but the API asks for a login)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SDWAN_MODE", "patched")

DOCS = {
    "vuln": {"title": "Cisco SD-WAN Manager", "version": "20.12.5"},
    "patched": {"title": "Cisco Catalyst SD-WAN Manager", "version": "20.18.2.2"},
    "other": {"title": "Acme Fleet Manager", "version": "20.12.5"},
    "cert_vuln": {"title": "Cisco SD-WAN Manager", "version": "20.12.4"},
    "cert_fixed": {"title": "Cisco SD-WAN Manager", "version": "20.12.5"},
    "cert_2014": {"title": "Cisco Catalyst SD-WAN Manager", "version": "20.14.1"},
    "cert_401": {"title": "Cisco SD-WAN Manager", "version": "20.12.401"},
    "cert_5part": {"title": "Cisco SD-WAN Manager", "version": "20.12.4.0.4"},
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/dataservice/client/about":
            self._send(404, "Not found")
        elif MODE == "auth":
            self._send(302, "", headers=[("Location", "/login.html")])
        else:
            self._send(200, json.dumps({"data": DOCS[MODE]}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
