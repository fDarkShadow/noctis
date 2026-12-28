#!/usr/bin/env python3
"""WordPress mock for the Quickcreator plugin (CVE-2025-11504).

QC_MODE: vuln (0.1.17) or patched (0.1.18, no dupasrala.txt).
QC_VARIANT: nofile (vulnerable version, the file was never written), nokey (file written before any key was
stored), catchall (the file name answers the site's home page) or other (another site that serves a
"token - key" line for every path).
QC_PREFIX: serve WordPress under a subdirectory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("QC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("QC_VARIANT", "")
PREFIX = os.environ.get("QC_PREFIX", "")
BASE = "/wp-content/plugins/quickcreator/"
LEAK = " - 3b1f6c0e-mock-api-key-9d27"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "other":
            return self._send(200, LEAK)
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == BASE + "readme.txt":
            version = "0.1.17" if VULN else "0.1.18"
            return self._send(200, f"=== Quickcreator - AI Blog Writer ===\nStable tag: {version}\n")
        if VARIANT == "catchall":
            return self._send(200, "<html><title>Home - our blog</title></html>", "text/html")
        if path == BASE + "dupasrala.txt" and VULN and VARIANT != "nofile":
            return self._send(200, " - " if VARIANT == "nokey" else LEAK)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
