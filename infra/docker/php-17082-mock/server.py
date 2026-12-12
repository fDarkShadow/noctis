#!/usr/bin/env python3
"""PHP Apache handler chunked POST body XSS mock (CVE-2018-17082).

PHP17082_MODE:
  vuln     a POST with Transfer-Encoding: chunked and an unframed body returns that body as HTML (200)
  patched  the same request is refused with 400
  echo     honeypot: every POST body is returned as HTML, chunked or not
"""
import os
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PHP17082_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        chunked = "chunked" in self.headers.get("Transfer-Encoding", "").lower()
        try:
            if chunked:
                self.connection.settimeout(0.5)
                data = self.rfile.read1(4096)
            else:
                data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        except (socket.timeout, OSError):
            data = b""
        text = data.decode("latin-1")
        if MODE == "echo" or (MODE == "vuln" and chunked and self.path == "/index.php"):
            self._send(200, "<html><body>%s</body></html>" % text)
        elif chunked and MODE == "patched":
            self._send(400, "<html><body>Bad Request</body></html>")
        else:
            self._send(200, "<html><body>ok</body></html>")

    def do_GET(self):
        self._send(200, "<html><body>ok</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
