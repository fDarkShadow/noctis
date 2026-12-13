#!/usr/bin/env python3
"""QNAP NAS /cgi-bin/cgi.cgi heap overflow (NAS-201701-06) mock.

QNAPHEAP_MODE:
  vuln     a password (p) of 264 bytes or more overflows a heap buffer: the CGI aborts and the glibc
           "Memory map" dump ends up in the reply
  patched  the length is checked, the login page is returned
  echo     honeypot that answers every request with a page quoting the request line
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("QNAPHEAP_MODE", "patched")
CRASH = ("*** Error in `cgi.cgi\': malloc(): memory corruption: 0x0000000001c2d6b0 ***\n"
         "======= Backtrace: =========\n/lib/libc.so.6(+0x7f4e6)[0x7f1c4a9e24e6]\n"
         "======= Memory map: ========\n00400000-00552000 r-xp 00000000 08:01 1331 /home/httpd/cgi-bin/cgi.cgi\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>You asked for %s -- ======= Memory map: ========?</body></html>" % u.path)
        if u.path != "/cgi-bin/cgi.cgi":
            return self._send(404, "<html><body>Not Found</body></html>")
        p = parse_qs(u.query).get("p", [""])[0]
        if MODE == "vuln" and len(p) >= 264:
            return self._send(500, CRASH)
        return self._send(200, "<html><body>QNAP Turbo NAS login</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
