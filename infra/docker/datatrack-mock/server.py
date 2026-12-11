#!/usr/bin/env python3
# Mock for CVE-2010-2043 / CVE-2010-2078 / CVE-2010-2079 — DataTrack System <= 3.5
# (ASP.NET: GET /web.config%5C returns the file's source; GET /%u00A0/ lists the
# application root).
#
# DATATRACK_MODE
#   vuln    : both flaws present.
#   config  : only the web.config%5C flaw.
#   listing : only the %u00A0 listing flaw.
#   patched : request filtering — every odd path answers 404.
#   blanket : answers EVERY path with the web.config text and a listing page — the
#             feed's absent-name control must keep it from being reported.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DATATRACK_MODE", "patched")

CONFIG = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    "<configuration>\n"
    "  <appSettings>\n"
    '    <add key="Example" value="not-a-secret" />\n'
    "  </appSettings>\n"
    "  <system.web>\n"
    '    <compilation debug="false" />\n'
    "  </system.web>\n"
    "</configuration>\n"
)
LISTING = (
    "<html><head><title>localhost - /</title></head><body><H1>localhost - /</H1><hr>\n"
    "<pre>Directory Listing -- /<br><br>\n"
    '<A HREF="/Bin/">Bin/</A><br>\n<A HREF="/Web.config">Web.config</A><br></pre><hr></body></html>\n'
)
NOT_FOUND = "<html><body><h1>404 Not Found</h1></body></html>"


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
        p = self.path
        if MODE == "blanket":
            self._send(200, CONFIG + LISTING)
            return
        if MODE in ("vuln", "config") and p == "/web.config%5C":
            self._send(200, CONFIG, "text/plain")
        elif MODE in ("vuln", "listing") and p == "/%u00A0/":
            self._send(200, LISTING)
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
