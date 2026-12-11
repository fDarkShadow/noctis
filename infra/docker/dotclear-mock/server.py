#!/usr/bin/env python3
"""Dotclear mock — version via CHANGELOG (CVE-2011-1584).

DC_VERSION  release shown at the top of /dotclear/CHANGELOG (default 2.2.3).
DC_FOOTER   "1" (default): front page carries the "Powered by Dotclear" footer;
            "0": a page without it (not Dotclear) while CHANGELOG still exists.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("DC_VERSION", "2.2.3")
FOOTER = os.environ.get("DC_FOOTER", "1") == "1"
BASE = "/dotclear"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == BASE + "/index.php":
            foot = ('<div id="footer"><p>Powered by <a href="http://www.dotclear.net/">Dotclear</a></p></div>'
                    if FOOTER else '<div id="footer"><p>My blog</p></div>')
            return self._send(200, "<html><body><h1>Blog</h1>" + foot + "</body></html>")
        if path == BASE + "/CHANGELOG":
            return self._send(200, "Dotclear %s\n  * Fixes\n\nDotclear 2.0\n  * Release\n" % VERSION, "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
