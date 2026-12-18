#!/usr/bin/env python3
"""Magic AirMusic web interface mock (no CVE).

AIRMUSIC_MODE
  vuln     Server: magic iRadio + AirMusic page on /
  page     generic Server header, AirMusic page on / (title + SetDevName + ids: still >= 2 markers)
  patched  404 everywhere
  one      only one marker (the Server header) -> below the threshold (FP guard)
  echo     AirMusic page on every path (control must suppress it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("AIRMUSIC_MODE", "patched")
PAGE = (
    "<html><head><title>AirMusic</title><script>SetDevName('AirMusic','Radio');SWDisp('AirMusic','x');</script></head>"
    '<body><div id="wifi_AirMusic">WiFi</div></body></html>'
)
ONE = "<html><head><title>Welcome</title></head><body>radio</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "magic iRadio" if MODE in ("vuln", "one") else "nginx"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            if MODE in ("vuln", "page"):
                return self._send(200, PAGE)
            if MODE == "one":
                return self._send(200, ONE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
