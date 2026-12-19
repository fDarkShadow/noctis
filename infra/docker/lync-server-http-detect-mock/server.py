#!/usr/bin/env python3
"""Microsoft Lync Server detection (HTTP) mock (no CVE).

GET /

LYNC_MODE
  vuln     Server: RTC/6.0
  patched  404 with an unrelated Server header
  partial  other Server value (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LYNC_MODE", "patched")


SERVER = {"vuln": "RTC/6.0", "partial": "Microsoft-IIS/8.5"}.get(MODE, "nginx")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        if MODE == "patched":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"<html><body>Lync</body></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
