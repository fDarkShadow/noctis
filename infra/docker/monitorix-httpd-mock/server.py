#!/usr/bin/env python3
"""Monitorix built-in HTTP server mock — command execution through the request path.

Behaviour follows lib/HTTPServer.pm of Monitorix 3.3.0 (handle_request): the path is turned into a
target, and open(IN, $target) on "|cmd|" runs cmd with its output going to the connection before
the 404 page. The mock does not run a shell: it evaluates the one command shape the feed sends,
`echo${IFS}WORD$((a*b))`, and prints WORD plus the product.

MONITORIX_MODE:
  vuln     3.3.0: "/|cmd|" output precedes the 404 page
  patched  3.3.1: input sanitized, plain 404 page (path echoed)
  echo     honeypot: Monitorix banner, 404 page echoing the path and the raw expression, nothing run
  nobanner vuln behaviour but a Server header of another product (not Monitorix)
"""
import os
import re
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MONITORIX_MODE", "patched")
CMD = re.compile(r"^\|echo(?:\$\{IFS\}| )([A-Za-z]+)\$\(\((\d+)\*(\d+)\)\)\|$")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def version_string(self):
        return "Monitorix HTTP Server" if MODE != "nobanner" else "nginx"

    def do_GET(self):
        path = self.path.split("?")[0]
        target = unquote(path)[1:]
        out = b""
        if MODE in ("vuln", "nobanner"):
            m = CMD.match(target)
            if m:
                out = ("%s%d\n" % (m.group(1), int(m.group(2)) * int(m.group(3)))).encode()
        if path == "/":
            body = b"<html><body>Monitorix</body></html>"
            self.send_response(200)
        else:
            body = ("<!DOCTYPE HTML><html><head><title>404 Not Found</title></head><body>"
                    "<h1>Not Found</h1>The requested URL %s was not found on this server.<p>"
                    "</body></html>" % path).encode()
            self.wfile.write(out)  # the shell's output reaches the socket before the headers
            self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self): self.do_GET()
    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
