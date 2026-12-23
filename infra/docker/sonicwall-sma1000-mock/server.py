#!/usr/bin/env python3
import os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SONICWALL_SMA_MODE", "patched") == "vuln"

VULN_BODY = (
    b"<html><head><title>Appliance Management Console</title></head>"
    b"<body><h1>SMA 1000 - Appliance Management Console</h1>"
    b"<p>Version 12.4.3.02804</p></body></html>"
)
PATCHED_BODY = (
    b"<html><head><title>Appliance Management Console</title></head>"
    b"<body><h1>SMA 1000 - Appliance Management Console</h1>"
    b"<p>Version 12.4.3.02900</p></body></html>"
)


# SMA_VERSION overrides the version line (range boundary hosts, dashed form).
SMA_VERSION = os.environ.get("SMA_VERSION")
if SMA_VERSION:
    VULN_BODY = PATCHED_BODY = (
        "<html><head><title>Appliance Management Console</title></head>"
        "<body><h1>SMA 1000 - Appliance Management Console</h1>"
        f"<p>Version {SMA_VERSION}</p></body></html>"
    ).encode()


# SONICWALL_SMA_MODE=other: another product printing a lower version on the same path.
if os.environ.get("SONICWALL_SMA_MODE") == "other":
    VULN_BODY = PATCHED_BODY = b"<html><head><title>Portal</title></head><body>Version 12.4.3-02000</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", location=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(302, b"", location="/appliance/login")
        elif path == "/appliance/login":
            body = VULN_BODY if VULN_MODE else PATCHED_BODY
            self._send(200, body)
        else:
            self._send(404, b"Not found")

    def do_POST(self):
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
