#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# SS_MODE: vuln (redirect pages served), patched (404), catchall (every path returns the redirect page)
MODE = os.environ.get("SS_MODE", "patched")
ROOT = '<html><head><meta HTTP-EQUIV=REFRESH CONTENT="0; URL=/SiteScope/htdocs/SiteScope.html"></head><body>A HREF=/SiteScope/htdocs/SiteScope.html</body></html>'
APP = '<html><head><title>Freshwater Software</title><meta HTTP-EQUIV=REFRESH CONTENT="0; URL=SiteScope.html"></head></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, ROOT)
        if MODE == "vuln" and p == "/":
            return self._send(200, ROOT)
        if MODE == "vuln" and p == "/SiteScope/htdocs/SiteScope.html":
            return self._send(200, APP)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
