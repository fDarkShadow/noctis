#!/usr/bin/env python3
"""tcPbX /tcpbx/ tcpbx_lang cookie LFI mock.

TCPBX_MODE: vuln (the cookie path is included) | patched (cookie ignored) |
blanket (honeypot: every request answers with the tcPbX page plus passwd content)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("TCPBX_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\n"
PAGE = "<html><head><title>tcPbX</title></head><body>tcPbX login<a href=\"http://www.tcpbx.org\">www.tcpbx.org</a>{extra}</body></html>"
FILES = {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._send(200, PAGE.format(extra=PASSWD))
        elif path.rstrip("/") == "/tcpbx":
            extra = ""
            if MODE == "vuln":
                name = unquote(self._cookie("tcpbx_lang")).split("\x00")[0]
                name = "/" + name.replace("../", "").lstrip("/")
                extra = FILES.get(name, "")
            self._send(200, PAGE.format(extra=extra))
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
