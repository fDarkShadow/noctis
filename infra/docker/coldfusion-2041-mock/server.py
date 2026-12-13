#!/usr/bin/env python3
import os
import socketserver
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN_MODE = os.environ.get("CF_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        if self.path.startswith("/CFIDE/adminapi/base.cfc"):
            # vuln: CR/LF in the path is decoded into the Location header block unfiltered;
            # patched: the path is kept percent-encoded in the redirect target.
            loc = unquote(self.path) if VULN_MODE else self.path
            raw = ("HTTP/1.1 302 Moved Temporarily\r\nLocation: %s/\r\nContent-Length: 0\r\n\r\n" % loc)
            self.wfile.write(raw.encode("latin-1", "replace"))
        else:
            body = b"<html><body>404 Not Found</body></html>"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
