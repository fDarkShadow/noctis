#!/usr/bin/env python3
"""Horde IMP mock for CVE-2010-0463 (IMP <= 4.3.6 does not disable DNS prefetching).

The version is served by the IMP "test.php" page, as in the real product:
    <li>IMP: H3 (4.3.6)</li>

HORDE0463_VERSION  IMP release shown by test.php (vuln 4.3.6, patched 4.3.7)
HORDE0463_BASE     folder of the install (default /horde/imp)
HORDE0463_LAYOUT   normal   : test.php lists the version
                   noversion: test.php answers 200 without an IMP version line
                   decoy    : a generic page that only mentions the text in prose
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("HORDE0463_VERSION", "4.3.7")
BASE = os.environ.get("HORDE0463_BASE", "/horde/imp").rstrip("/")
LAYOUT = os.environ.get("HORDE0463_LAYOUT", "normal")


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
        path = self.path.split("?", 1)[0]
        if path == BASE + "/test.php":
            if LAYOUT == "normal":
                line = "<li>IMP: H3 (%s)</li>" % VERSION
            elif LAYOUT == "decoy":
                line = "<p>We previously ran IMP: H3 (%s) on another host.</p>" % VERSION
            else:
                line = "<li>PHP Version: 5.3.2</li>"
            self._send(200, "<html><head><title>IMP: Test</title></head><body>"
                       "<h1>Horde Application Framework Test</h1><ul>%s</ul></body></html>" % line)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
