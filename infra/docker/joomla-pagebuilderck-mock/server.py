#!/usr/bin/env python3
"""Page Builder CK manifest mock for CVE-2026-56290.
Modes (PBCK_MODE): vuln (3.5.10), patched (3.6.0), backport (3.4.10), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PBCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/administrator/components/com_pagebuilderck/pagebuilderck.xml" or MODE == "other":
            self._send(404, "Not found")
            return
        version = {"vuln": "3.5.10", "patched": "3.6.0", "backport": "3.4.10"}[MODE]
        self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component">\n'
                        "  <name>com_pagebuilderck</name>\n  <version>%s</version>\n</extension>\n" % version,
                   "application/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
