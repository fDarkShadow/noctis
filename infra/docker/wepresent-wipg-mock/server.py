#!/usr/bin/env python3
# Mock for the wePresent WiPG login.cgi arbitrary file read.
#
# WIPG_MODE
#   vuln     : /cgi-bin/login.cgi?src=<path> returns the file the ../ path reaches (only /bin/mountstor.sh exists).
#   patched  : login.cgi ignores src and returns the login page.
#   blanket  : returns the script for every request of login.cgi — the absent-file control keeps it from being reported.
#   honeypot : returns the script for any src ENDING in mountstor.sh — the control path ends with the same file.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WIPG_MODE", "patched")

SCRIPT = "#!/bin/sh\nLOGFILE=/tmp/mountstor.log\necho start >> $LOGFILE\n"
LOGIN = "<html><body><form action=\"login.cgi\"><input name=\"user\"></form></body></html>"
FILES = {"/bin/mountstor.sh": SCRIPT}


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

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/cgi-bin/login.cgi":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        src = dict(parse_qsl(parts.query, keep_blank_values=True)).get("src")
        if MODE == "blanket":
            self._send(200, SCRIPT, "text/plain")
        elif MODE == "honeypot" and src is not None and src.endswith("mountstor.sh"):
            self._send(200, SCRIPT, "text/plain")
        elif MODE in ("vuln", "honeypot") and src is not None:
            content = FILES.get(posixpath.normpath("/" + src))
            if content is None:
                self._send(200, LOGIN)
            else:
                self._send(200, content, "text/plain")
        else:
            self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
