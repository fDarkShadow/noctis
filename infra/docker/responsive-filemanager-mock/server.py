#!/usr/bin/env python3
"""Responsive FileManager CVE-2026-5482: manager page. patched = access key required.
RFM_VERSION overrides the release, RFM_OTHER=1 serves another file manager."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("RFM_MODE", "patched") == "vuln"
VERSION = os.environ.get("RFM_VERSION", "9.14.0")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/filemanager/dialog.php":
            return self._send(404, "Not found")
        if os.environ.get("RFM_OTHER") == "1":
            return self._send(200, f'<title>File Manager</title><link href="css/style.css?v={VERSION}">')
        if not VULN:
            return self._send(200, "Access Denied!")
        self._send(200, f'<!DOCTYPE html>\n<html>\n<head>\n<title>Responsive FileManager</title>\n'
                        f'<link href="css/style.css?v={VERSION}" rel="stylesheet" type="text/css" />\n</head>\n</html>\n')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
