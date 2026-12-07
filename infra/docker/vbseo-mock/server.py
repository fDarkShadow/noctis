#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("VBSEO_MODE", "patched") == "vuln"
VERSION = os.environ.get("VBSEO_VERSION", "3.6.0" if VULN_MODE else "3.6.1")
# footer layout: linked (real form), plain, none (footer hidden)
LAYOUT = os.environ.get("VBSEO_LAYOUT", "linked")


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

    def _footer(self):
        if LAYOUT == "none":
            return ""
        if LAYOUT == "plain":
            return "<div>Search Engine Optimization by vBSEO %s</div>" % VERSION
        return ('<div>Search Engine Optimization by <a rel="nofollow" '
                'href="http://www.crawlability.com/vbseo/">vBSEO %s</a> '
                '&copy;2011, Crawlability, Inc.</div>' % VERSION)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/forum/"):
            self._send(200, "<html><head><title>Forum</title></head><body>"
                            "<h1>Community forum</h1>%s</body></html>" % self._footer())
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
