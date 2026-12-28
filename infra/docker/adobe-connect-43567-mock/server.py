#!/usr/bin/env python3
"""Adobe Connect Web Services common-info action (CVE-2025-43567).

LOT_MODE: vuln (12.8) or patched (12.9). MOCK_MODE: other (same path, not Adobe Connect), 114 (an 11.4.9 release,
affected too).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")


def info():
    head = '<?xml version="1.0" encoding="utf-8"?><results><status code="ok"/>'
    if MODE == "other":
        return head + "<info><version>1.0</version></info></results>"
    version = "11.4.9" if MODE == "114" else ("12.8" if VULN else "12.9")
    return head + ('<common locale="en" time-zone-id="85"><cookie>breezbreezxyz</cookie>'
                   "<host>https://connect.example.com</host><version>%s</version></common></results>" % version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/api/xml?action=common-info"
        body = (info() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/xml" if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
