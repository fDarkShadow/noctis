#!/usr/bin/env python3
"""pearweb /get/<package>/<version> mock (CVE-2026-25241), modelled on release::HTTPdownload of 1.32.0 (vuln: the
version is interpolated into SQL) and 1.33.0 (patched: bound). PEARWEB_MODE: vuln / patched / other (echoes the path)."""
import html
from urllib.parse import unquote
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


MODE = os.environ.get("PEARWEB_MODE", "patched")


class Handler(Base):
    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        if MODE == "other":
            self.send(404, "Not found: " + html.escape(path), "text/html")
            return
        parts = path.split("/")
        if len(parts) != 4 or parts[1] != "get" or parts[2] != "PEAR":
            self.send(404, "release download:: package does not exist", "text/html")
            return
        version = parts[3]
        if MODE == "vuln" and version.count("'") == 1:
            if " UNION SELECT 0 -- " in version:
                self.send(404, "release download:: no version information found", "text/html")
            else:
                self.send(404, "DB Error: syntax error", "text/html")
            return
        self.send(404, "File not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
