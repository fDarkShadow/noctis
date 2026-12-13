#!/usr/bin/env python3
"""Loxone Miniserver /dev/cfg CRLF injection XSS mock (no CVE).

LX_MODE:
  vuln      /dev/cfg/<path> splits the reply at an encoded CR LF CR LF and puts what follows into the body of the
            "Loxone Miniserver error" page
  patched   the CR LF characters are removed, the markup is not reflected
  catchall  every path answers the request path unescaped (no Loxone error title), must stay clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("LX_MODE", "patched")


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
        if MODE == "catchall":
            return self._send(200, "<html><body>%s</body></html>" % unquote(self.path))
        if self.path.startswith("/dev/cfg/"):
            rest = unquote(self.path[len("/dev/cfg/"):])
            if MODE == "vuln" and "\r\n\r\n" in rest:
                tail = rest.split("\r\n\r\n", 1)[1]
                return self._send(200, "<html><head><title>x</title></head><body><h1>Loxone Miniserver error</h1>"
                                       "<p>Loxone Miniserver error</p></body></html>" + tail)
            return self._send(404, "<html><body><h1>Loxone Miniserver error</h1></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
