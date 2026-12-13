#!/usr/bin/env python3
"""IIS tilde short-name mock. IISTILDE_MODE: vuln (IIS 8.5 style: matching wildcard 404, non-matching 400) |
vuln7 (IIS 7.5 style: error page with Error Code 0x00000000 / 0x80070002) | patched (every tilde wildcard 404).
IISTILDE_OTHER=1: Server header is not IIS."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IISTILDE_MODE", "patched")
SERVER = "Apache/2.4.58" if os.environ.get("IISTILDE_OTHER", "") == "1" else ("Microsoft-IIS/7.5" if MODE == "vuln7" else "Microsoft-IIS/8.5")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if "~" in p and "*" in p:
            invalid = "1234567890" in p
            if MODE == "vuln":
                return self._send(400 if invalid else 404, "Bad Request" if invalid else "Not found")
            if MODE == "vuln7":
                code = "0x80070002" if invalid else "0x00000000"
                return self._send(404, "<table><tr><th>Error Code</th><td>%s</td></tr></table>" % code)
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
