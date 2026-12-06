#!/usr/bin/env python3
"""CoreHTTP mock (CVE-2009-3586).

Reproduces the raw reply of CoreHTTP 0.5.3.1 (src/http.c): an HTTP/1.1 status
line, `Server: corehttp-<version>`, Content-Type and `Connection: close`, with no
Date or Content-Length header. Vuln mode advertises 0.5.3.1 (the last release);
patched mode is another server whose page still mentions "corehttp-0.5.3.1" in
its body, to check that only the Server header is read. COREHTTP_VERSION sets
the advertised CoreHTTP version (e.g. 0.5.3, 0.3.9.2, or a hypothetical 0.5.4)
and COREHTTP_SERVER the whole Server value. The overflowing request is never
reproduced: the feed must not send it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("COREHTTP_MODE", "patched") == "vuln"
VERSION = os.environ.get("COREHTTP_VERSION") or ("0.5.3.1" if VULN_MODE else "")
SERVER = os.environ.get("COREHTTP_SERVER") or (
    "corehttp-%s" % VERSION if VERSION else "Apache/2.4.58 (Unix)")

PAGE = (
    "<html><head><title>Welcome</title></head><body>"
    "<h1>It works</h1><p>Migration notes: this site used to run corehttp-0.5.3.1.</p>"
    "</body></html>\n"
)
PAGE404 = "<html><body><h1>404 Not found</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _raw(self, status, body):
        head = (
            "HTTP/1.1 %s\r\n"
            "Server: %s\r\n"
            "Content-Type: text/html\r\n"
            "Connection: close\r\n\r\n" % (status, SERVER)
        )
        self.wfile.write(head.encode())
        if self.command != "HEAD":
            self.wfile.write(body.encode())
        self.close_connection = True

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._raw("200 OK", PAGE)
        else:
            self._raw("404 Not found", PAGE404)

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
