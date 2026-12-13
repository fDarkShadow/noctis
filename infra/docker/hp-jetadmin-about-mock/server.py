#!/usr/bin/env python3
"""HP Web JetAdmin about page mock (no CVE).

JETADMIN_MODE  vuln (version 6.5) | patched (version 8.0) | echo (every path prints the 6.5 page)
JETADMIN_VERSION overrides the printed version in vuln mode.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JETADMIN_MODE", "patched")
VERSION = os.environ.get("JETADMIN_VERSION", "6.5" if MODE != "patched" else "8.0")


class Handler(BaseHTTPRequestHandler):
    server_version = "HP-Web-Server"

    def log_message(self, *args):
        pass

    def version_string(self):
        return "HP-Web-Server"

    def do_GET(self):
        page = ("<html><body><b>HP Web JetAdmin Version</b> <b>%s</b><br>Copyright HP</body></html>" % VERSION).encode()
        if MODE == "echo" or self.path == "/plugins/hpjwja/help/about.hts":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
            return
        body = b"Not found"
        self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
