#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# ASPCMS_MODE: vuln (news/news_data.mdb is served), patched (news/ is forbidden), catchall (any news/*.mdb is served)
MODE = os.environ.get("ASPCMS_MODE", "patched")
DIR = os.environ.get("ASPCMS_DIR", "/cms").rstrip("/")
DB = b"\x00\x01\x00\x00Standard Jet DB\x00\x01\x00\x00"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path.startswith(DIR + "/news/") and u.path.endswith(".mdb"):
            if MODE == "catchall" or (MODE == "vuln" and u.path == DIR + "/news/news_data.mdb"):
                return self._send(200, DB, "application/x-msaccess")
            if MODE == "patched":
                return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
