#!/usr/bin/env python3
"""Mock for Allaire/Macromedia JRun directory browsing (CVE-2001-1510, MPSB01-13).

Vuln (JRUN1510_MODE=vuln): "<dir>/%3f.jsp" under "", /images and /html answers 200 with a
  "Directory Listing For" page; everything else (plain paths, absent directories) is 404.
Patched: every path answers 404.
Catchall: every path answers 200 with a directory listing (a listing server) — the feed's
  control requests must suppress it.
Plain: the plain directory URLs are listed as well as the %3f.jsp ones (listing enabled
  by configuration, not the JRun defect) — the plain-directory control must suppress it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JRUN1510_MODE", "patched")
DIRS = ("", "/images", "/html")
LISTING = (
    "<html><head><title>Directory Listing For /</title></head><body>"
    "<h1>Directory Listing For /</h1><ul><li>WEB-INF</li><li>index.html</li></ul></body></html>"
)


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
        path = self.path
        if MODE == "catchall":
            return self._send(200, LISTING)
        if MODE == "plain" and path.rstrip("/") in DIRS:
            return self._send(200, LISTING)
        if MODE in ("vuln", "plain") and path.endswith("/%3f.jsp") and path[: -len("/%3f.jsp")] in DIRS:
            return self._send(200, LISTING)
        self._send(404, "<h1>Not Found</h1>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
