#!/usr/bin/env python3
"""CUPS .shtml error page XSS mock (CVE-2014-2856).

CUPS2856_MODE:
  vuln     the error page for a .shtml path echoes the path unencoded
  patched  the path is HTML-encoded
  header   honeypot: the payload only appears in a Location header, never in the body
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("CUPS2856_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "CUPS/1.7"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "CUPS/1.7 IPP/2.1"

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path)
        if MODE == "header":
            self._send(302, "<html><body>Moved</body></html>", [("Location", path)])
            return
        if path.endswith(".shtml"):
            shown = path if MODE == "vuln" else html.escape(path)
            self._send(404, "<HTML><HEAD><TITLE>Not Found - CUPS v1.7</TITLE></HEAD><BODY><H1>Not Found</H1>"
                            "<P>The requested file %s was not found.</P></BODY></HTML>" % shown)
            return
        self._send(200, "<HTML><HEAD><TITLE>Home - CUPS v1.7</TITLE></HEAD><BODY>CUPS</BODY></HTML>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
