#!/usr/bin/env python3
"""WordPress with Flex QR Code Generator 1.2.5 (vuln) / 1.2.6 (patched).

MOCK_VARIANT: subdir (site under /blog), catchall (every AJAX action returns the plugin message).
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FLEXQR_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        prefix = "/blog" if VARIANT == "subdir" else ""
        if self.path != prefix + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif VARIANT == "catchall" or (MODE == "vuln" and form.get("action") == ["flexqr_save_qr"]):
            self._send(200, '{"success":false,"data":{"message":"Missing QR data."}}', "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
