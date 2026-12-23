#!/usr/bin/env python3
"""FiftyOne App server (CVE-2026-80426): vuln (1.20.1), patched (1.21.0), other product."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FIFTYONE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/fiftyone":
            version = "1.21.0" if MODE == "patched" else "1.20.1"
            self._send(200, '{"version": "%s", "dev": false}' % version, "application/json")
        elif path == "/":
            title = "Some dashboard" if MODE == "other" else "FiftyOne"
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
