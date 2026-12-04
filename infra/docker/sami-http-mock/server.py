#!/usr/bin/env python3
"""Sami HTTP Server mock (CVE-2004-0292).

Only the HTTP Server banner matters: Sami HTTP Server answers with
`Server: Sami HTTP Server v<version>`. Vuln mode advertises 1.0.4 (the release in
the advisory), patched mode 1.0.5 (first version the OpenVAS check no longer
flags). SAMI_VERSION overrides the advertised version (e.g. 0.9, 1.0, 1.0.10) to
exercise the version compare. The overflow itself is never reproduced: the feed
must not send it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SAMI_MODE", "patched") == "vuln"
VERSION = os.environ.get("SAMI_VERSION") or ("1.0.4" if VULN_MODE else "1.0.5")

PAGE = (
    "<html><head><title>Sami HTTP Server</title></head><body>"
    "<h1>Welcome</h1><p>Sami HTTP Server is running.</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "Sami HTTP Server v%s" % VERSION

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
