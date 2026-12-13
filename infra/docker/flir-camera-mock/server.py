#!/usr/bin/env python3
"""FLIR Systems camera /api/xml?file= arbitrary file read mock.

Pure simulation (no file I/O): /api/xml?file=<path> "reads" /etc/shadow for that exact path.

FLIR_MODE
  vuln       /api/xml?file=/etc/shadow returns a root shadow line; other files return an XML error.
  patched    the file parameter is ignored.
  honeypot   not this bug: every file value returns the shadow line (the random-file control must
             suppress the finding).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FLIR_MODE", "patched")
SHADOW = "root:$1$Xx12abcd$Zk9mN3pQ7rS5tU1vW2yZ0/:16000:0:99999:7:::\ndaemon:*:16000:0:99999:7:::\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/api/xml":
            self._send(404, "Not found", "text/plain")
            return
        f = parse_qs(parts.query).get("file", [""])[0]
        if MODE == "honeypot" or (MODE == "vuln" and f == "/etc/shadow"):
            self._send(200, SHADOW, "text/plain")
        elif MODE == "vuln":
            self._send(200, "<error>file not found</error>")
        else:
            self._send(200, "<result/>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
