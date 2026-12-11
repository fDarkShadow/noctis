#!/usr/bin/env python3
"""F-Secure Policy Manager WebReporting reflected XSS mock (CVE-2011-1102).

FSECURE_MODE=vuln      unknown-path error page echoes the path unescaped.
FSECURE_MODE=patched   error page escapes the path.
FSECURE_MODE=plain     404 page that does not echo the path.
FSECURE_MODE=echo      request-echo honeypot: 200 with the raw request line and headers.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("FSECURE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = unquote(self.path)
        if MODE == "echo":
            txt = self.requestline + "\n" + "".join("%s: %s\n" % kv for kv in self.headers.items())
            body = ("<html><body><pre>" + txt + "</pre>\n" + unquote(txt) + "</body></html>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if MODE == "vuln":
            page = "<html><body><h1>404 Not Found</h1>The requested URL %s was not found</body></html>" % path
        elif MODE == "patched":
            page = "<html><body><h1>404 Not Found</h1>The requested URL %s was not found</body></html>" % html.escape(path)
        else:
            page = "<html><body><h1>404 Not Found</h1></body></html>"
        body = page.encode()
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
