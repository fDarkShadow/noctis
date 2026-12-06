#!/usr/bin/env python3
"""Oracle HTTP Server (Apache 1.3 + JServ + Oracle JSP) mock.

Only the Server banner matters. Vuln mode advertises the Oracle iAS 1.0.2 /
8.1.7 banner on Windows with ApacheJServ/1.1; patched mode the same server with
ApacheJServ/1.1.2. ORACLE_JSP_SERVER overrides the whole Server value to
exercise the version/OS match. The path-translation request itself is never
needed: the page body mentions ApacheJServ/1.0 in every mode to check that only
the Server header is read.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ORACLE_JSP_MODE", "patched") == "vuln"
DEFAULT = (
    "Oracle HTTP Server Powered by Apache/1.3.12 (Win32) ApacheJServ/1.1 "
    "mod_ssl/2.6.4 OpenSSL/0.9.5a mod_perl/1.24"
    if VULN_MODE else
    "Oracle HTTP Server Powered by Apache/1.3.19 (Win32) ApacheJServ/1.1.2 "
    "mod_ssl/2.8.1 OpenSSL/0.9.5a mod_perl/1.25"
)
SERVER = os.environ.get("ORACLE_JSP_SERVER") or DEFAULT

PAGE = (
    "<html><head><title>Oracle HTTP Server</title></head><body>"
    "<h1>Welcome to Oracle iAS</h1>"
    "<p>Release notes: upgraded from ApacheJServ/1.0 last year.</p>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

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
