#!/usr/bin/env python3
"""Mock of the SWFUpload script of the WordPress Developer Tools plugin (CVE-2025-9314). patched: plugin removed.

DEVTOOLS_MODE: vuln, patched, other (a different product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DEVTOOLS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._send(200, "Upload complete")
        if MODE != "vuln" or self.path != "/wp-content/plugins/developer-tools/libs/swfupload/upload.php":
            return self._send(404, "Not Found")
        if b'name="Filedata"; filename="' not in data or b'name="ADMINEMAIL"' in data:
            return self._send(200, "There was a problem with the upload")
        self._send(200, "Flash requires that we output something or it won't fire the uploadSuccess event")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
