#!/usr/bin/env python3
"""httpdx mock (CVE-2009-3711).

Only the HTTP Server banner matters: httpdx answers every request with
`Server: httpdx/<version> (Win32)`. Vuln mode advertises 1.4 (the version the
Metasploit module targets), patched mode the fixed 1.4.4. HTTPDX_VERSION overrides
the advertised version (e.g. 1.4.3, 0.5b, 1.5.4) to exercise the version compare.
The overflow itself is never reproduced: the feed must not send it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("HTTPDX_MODE", "patched") == "vuln"
VERSION = os.environ.get("HTTPDX_VERSION") or ("1.4" if VULN_MODE else "1.4.4")

PAGE = (
    "<html><head><title>httpdx</title></head><body>"
    "<h1>It works!</h1><p>httpdx web server</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "httpdx/%s (Win32)" % VERSION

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
