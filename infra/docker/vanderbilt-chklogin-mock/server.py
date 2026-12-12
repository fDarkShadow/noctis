#!/usr/bin/env python3
"""Vanderbilt IP camera chklogin.cgi file disclosure mock.

VANDER_MODE: vuln (file returns the named file) | patched (chklogin.cgi answers an error page) |
blanket (honeypot: every request answers 200 with passwd content)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("VANDER_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/bin/false\n"
FILES = {"/etc/passwd": PASSWD}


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
        parts = urlsplit(self.path)
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif parts.path == "/chklogin.cgi" and MODE == "vuln":
            name = (parse_qs(parts.query).get("file") or [""])[0]
            name = "/" + name.replace("../", "").lstrip("/")
            body = FILES.get(name)
            if body is None:
                self._send(404, "<html><body>File not found</body></html>", "text/html")
            else:
                self._send(200, body)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
