#!/usr/bin/env python3
# Mock web server that reflects the requested URL on pages that do not exist (generic reflected XSS).
#
# GXSS_MODE
#   vuln    : every unknown URL (path and query) answers 200 text/html with the decoded URL printed unescaped.
#   patched : unknown URLs answer 404 with a fixed page, nothing is reflected.
#   plain   : the URL is reflected unescaped but as text/plain (not exploitable, must stay clean).
#   escaped : 200 text/html with the URL HTML-escaped (must stay clean).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("GXSS_MODE", "patched")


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
        url = unquote(self.path)
        if MODE == "vuln":
            return self._send(200, "<html><body>Page %s not found</body></html>" % url)
        if MODE == "plain":
            return self._send(200, "not found: %s" % url, "text/plain")
        if MODE == "escaped":
            return self._send(200, "<html><body>Page %s not found</body></html>" % html.escape(url))
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
