#!/usr/bin/env python3
"""DSX communication device detection mock (no CVE).

GET /INDEX.HTM            401 challenge page
GET /netburner-logo.gif   NetBurner logo (GIF)

DSX_DETECT_MODE
  vuln     401 page names DSX Access Systems
  netburner  generic "Your Authentication failed" 401 page + NetBurner logo GIF
  nologo   generic 401 page but no logo (must not be reported)
  patched  nothing served (404)
  echo     every path answers 200 with the DSX page (the 401 requirement rejects it)
  all401   every path answers the DSX 401 page (a whole-site realm: must be reported)
  partial  401 without markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DSX_DETECT_MODE", "patched")
DSX = "<html><body><strong>DSX Access Systems, Inc.</strong><H1>Your Authentication failed<BR></H1></body></html>"
GENERIC = "<html><body><H1>Your Authentication failed<BR></H1></body></html>"
PLAIN = "<html><body>Unauthorized</body></html>"
GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        if code == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="DSX"')
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, DSX)
        if MODE == "all401":
            return self._send(401, DSX)
        if path == "/INDEX.HTM":
            if MODE == "vuln":
                return self._send(401, DSX)
            if MODE in ("netburner", "nologo"):
                return self._send(401, GENERIC)
            if MODE == "partial":
                return self._send(401, PLAIN)
        if path == "/netburner-logo.gif" and MODE == "netburner":
            return self._send(200, GIF, "image/gif")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
