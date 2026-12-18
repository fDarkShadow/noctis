#!/usr/bin/env python3
"""libupnp (UPnP SDK) HTTP server detected mock (no CVE).

LIBUPNPD_MODE
  vuln     every reply carries Server: Linux/3.x UPnP/1.0 Portable SDK for UPnP devices/1.6.18
  patched  replies carry an unrelated Server header
  partial  Server header mentions UPnP but not the SDK (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LIBUPNPD_MODE", "patched")
SERVER = {
    "vuln": "Linux/3.10 UPnP/1.0 Portable SDK for UPnP devices/1.6.18",
    "partial": "Linux/3.10 UPnP/1.0 MiniUPnPd/2.1",
}.get(MODE, "nginx")


class Handler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = b"Not found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
