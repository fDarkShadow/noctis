#!/usr/bin/env python3
"""IP Power 9258 iocontrol.tgi unauthenticated access mock.

IPPOWER_MODE:
  vuln     the front page is the IP9258 interface and /tgi/iocontrol.tgi answers the I/O Control page without login
  patched  the tgi scripts ask for a login (401)
  echo     honeypot: every path answers the IP9258 front page followed by the I/O Control page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("IPPOWER_MODE", "patched")
FRONT = "<html><head><title>IP9258</title></head><body>IP Power</body></html>"
IOC = "<html><head><title>I/O Control</title></head><body><table><tr><td>Power1</td><td>On</td></tr></table></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, FRONT + IOC)
        if path == "/":
            return self._send(200, FRONT)
        if path == "/tgi/iocontrol.tgi":
            if MODE == "vuln":
                return self._send(200, IOC)
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="IP9258"'})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
