#!/usr/bin/env python3
"""KF Web Server mock — GET /%00 lists the web root.

KFWS_MODE: vuln (/%00 returns a directory listing), patched (/%00 is refused), catchall (every path returns the listing)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KFWS_MODE", "patched")
LISTING = "<html><body><table><tr><th>File Name</th><th>Size</th><th>Date</th><th>Type</th></tr><tr><td>index.html</td><td>1 KB</td><td>2004-01-01</td><td>html</td></tr></table></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall" or (MODE == "vuln" and self.path == "/%00"):
            return self._send(200, LISTING)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
