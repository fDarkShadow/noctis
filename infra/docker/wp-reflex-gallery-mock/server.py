#!/usr/bin/env python3
"""WordPress Reflex Gallery FileUploader php.php exposure mock (no CVE).

RG_MODE:
  vuln      the plugin script answers {"error":"No files were uploaded."} to a GET without a file
  patched   release 3.1.4: the script is gone (404)
  catchall  every GET answers 200 with the same JSON (the control path must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RG_MODE", "patched")
PATH = "/wp-content/plugins/reflex-gallery/admin/scripts/FileUploader/php.php"
ERR = '{"error":"No files were uploaded."}'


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
        path = self.path.split("?")[0]
        if MODE == "catchall":
            self._send(200, ERR)
        elif MODE == "vuln" and path == PATH:
            self._send(200, ERR)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
