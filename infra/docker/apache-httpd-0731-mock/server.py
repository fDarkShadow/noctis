#!/usr/bin/env python3
# Mock for CVE-2001-0731 — Apache mod_autoindex "?M=A" listing although index.html exists.
#
# APACHE_MODE
#   vuln     : "/" -> index.html page; "/?M=A" -> auto-generated "Index of /" listing.
#   patched  : "/" and "/?M=A" -> index.html page.
#   catchall : every path, the random control included, with ?M=A -> listing (clean).
#   listed   : "/" already a listing (no DirectoryIndex file) — outside this feed (clean).
#   nginx    : vuln behaviour but Server: nginx (clean).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")

INDEX = b"<html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>\n"
LISTING = (
    b"<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n"
    b"<html><head><title>Index of /</title></head><body>\n<h1>Index of /</h1>\n"
    b"<pre><img src=\"/icons/blank.gif\" alt=\"Icon \"> <a href=\"?N=D\">Name</a>"
    b"                    <a href=\"?M=A\">Last modified</a>      <a href=\"?S=A\">Size</a>\n<hr>\n"
    b"<a href=\"index.html\">index.html</a>           11-Dec-2026 21:00   71\n"
    b"<a href=\"backup.sql\">backup.sql</a>           11-Dec-2026 21:00  1.2M\n</pre></body></html>\n"
)


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = "nginx/1.25.3" if MODE == "nginx" else "Apache/1.3.20 (Win32)"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        sorted_q = query.startswith("M=A")
        if MODE == "catchall":
            self._send(200, LISTING if sorted_q else INDEX)
        elif MODE == "listed" and path == "/":
            self._send(200, LISTING)
        elif MODE in ("vuln", "nginx") and path == "/":
            self._send(200, LISTING if sorted_q else INDEX)
        elif path == "/":
            self._send(200, INDEX)
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
