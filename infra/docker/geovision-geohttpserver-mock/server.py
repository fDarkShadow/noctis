#!/usr/bin/env python3
"""Mock for the GeoVision GeoHttpServer ".../" directory traversal.

GEOHTTP_MODE
  vuln    : /.../.../.../.../windows/win.ini returns win.ini.
  patched : the traversal is refused.
  blanket : win.ini for every request.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GEOHTTP_MODE", "patched")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
HOME = "<html><head><title>GeoVision</title></head><body>GeoVision</body></html>"
TRAVERSAL = re.compile(r"^/(\.\.\./){3,}\.\.\./windows/win\.ini$|^/(\.\.\./){3}\.\.\./windows/win\.ini$", re.I)


class Handler(BaseHTTPRequestHandler):
    server_version = "GeoHttpServer"
    sys_version = ""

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
        if self.path == "/":
            self._send(200, HOME)
        elif MODE == "blanket":
            self._send(200, WIN_INI)
        elif MODE == "vuln" and TRAVERSAL.match(self.path):
            self._send(200, WIN_INI)
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
