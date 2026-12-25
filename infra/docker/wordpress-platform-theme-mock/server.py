#!/usr/bin/env python3
"""Platform theme settings export mock (CVE-2015-10143). Nothing can be written.

PLATFORM_MODE:
  vuln      1.4.3: the export answers anyone (PHP warnings first, as with display_errors on)
  patched   1.4.4: "Cheatin huh?"
  catchall  every request returns the export text (must stay clean)
PLATFORM_DIR  install folder ("" = web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PLATFORM_MODE", "patched")
EXPORT = os.environ.get("PLATFORM_DIR", "") + "/wp-admin/admin-post.php?page=pagelines&download=settings"
DATA = '<br />\n<b>Warning</b>: something<br />\na:2:{s:18:"pagelines_settings";a:0:{}s:18:"pagelines_template";b:0;}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall" or (MODE == "vuln" and self.path == EXPORT):
            return self._send(200, DATA)
        if self.path == EXPORT:
            return self._send(200, "Cheatin huh?")
        if "/wp-admin/admin-post.php" in self.path:
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
