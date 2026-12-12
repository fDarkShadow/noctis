#!/usr/bin/env python3
# Mock for the AVCON6 login.action redirect: OGNL injection.
#
# AVCON_MODE
#   vuln    : login.action?redirect:${...println('X'+(a*b))...} writes X<a*b> to the response.
#   patched : the prefix is ignored, the login page is returned.
#   echo    : reflects the raw URL in the body (never evaluates the product).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("AVCON_MODE", "patched")
PRINT = re.compile(r"println\('([^']*)'\+\((\d+)\*(\d+)\)\)")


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
        raw = unquote(self.path)
        if not raw.startswith("/login.action"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        elif MODE == "echo":
            self._send(200, "<html><body>" + raw + "</body></html>")
        elif MODE == "vuln" and "redirect:${" in raw:
            m = PRINT.search(raw)
            self._send(200, (m.group(1) + str(int(m.group(2)) * int(m.group(3))) + "\n") if m else "\n")
        else:
            self._send(200, "<html><body><form action=\"login.action\"></form></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
