#!/usr/bin/env python3
"""Chamilo CStudio big-upload.php (CVE-2026-45140). Modes: vuln, patched, other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CSTUDIO_MODE", "patched")
SCRIPT = "/plugin/CStudio/editor/import-project/inc/big-upload.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        url = urlsplit(self.path)
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other" or url.path != SCRIPT:
            self._send(404, "Not found")
        elif MODE == "patched":
            self._send(403, '{"errorStatus":1,"errorText":"Forbidden"}')
        elif "action=finish" in url.query:
            self._send(200, '{"errorStatus":1,"errorText":"Unable to move file after uploading: '
                            'CStudio\\/editor\\/import-project\\/files\\/noctis"}')
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
