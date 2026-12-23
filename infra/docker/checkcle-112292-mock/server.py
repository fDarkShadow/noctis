#!/usr/bin/env python3
"""CheckCle collections API (CVE-2026-112292). Modes: vuln, patched (rules require auth: empty list),
other (another application on the same API)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CHECKCLE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            title = "Dashboard" if MODE == "other" else "CheckCle"
            return self._send(200, "<html><head><title>%s</title></head></html>" % title, "text/html")
        if self.path.startswith("/api/collections/data_settings/records"):
            items = '[]' if MODE == "patched" else '[{"collectionName":"data_settings","retention_days":15}]'
            return self._send(200, '{"items":%s,"page":1,"perPage":1}' % items, "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
