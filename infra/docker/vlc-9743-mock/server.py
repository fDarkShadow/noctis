#!/usr/bin/env python3
"""VLC web interface request-path XSS mock (CVE-2014-9743).

VLC9743_MODE:
  vuln     the error page prints the requested path unencoded (names VLC)
  patched  the path is HTML-encoded
  anon     reflects the path unencoded but never names VLC (generic server)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("VLC9743_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "VLC stream output" if MODE != "anon" else "httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        # raw request line: http.server does not decode the path
        path = unquote(self.path)
        if MODE != "vuln" and MODE != "anon":
            path = html.escape(path)
        title = "VLC media player" if MODE != "anon" else "Not Found"
        body = ("<html><head><title>%s - Error</title></head><body>"
                "<h1>Error loading %s</h1></body></html>" % (title, path)).encode()
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
