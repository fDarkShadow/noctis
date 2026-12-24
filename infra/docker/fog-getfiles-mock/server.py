#!/usr/bin/env python3
"""FOG mock for the X-Requested-With authentication bypass (CVE-2025-58443).

FOG_MODE: vuln (header accepted, 1.5.10.1673), patched (header ignored, 1.5.10.1698), nogate (file listing closed to
everyone by a 403 front end, vulnerable version), other (not FOG: lists for anyone who sends the header)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FOG_MODE", "patched")
VERSION = os.environ.get("FOG_VERSION") or ("1.5.10.1698" if MODE == "patched" else "1.5.10.1673")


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
        path = urlsplit(self.path).path
        ajax = self.headers.get("X-Requested-With", "").lower() == "xmlhttprequest"
        if path == "/fog/management/index.php":
            brand = "Some Imaging Tool" if MODE == "other" else '<b>FOG</b> Project<a href="https://fogproject.org">'
            self._send(200, "<html><body>%s</body></html>" % brand)
        elif path == "/fog/service/getversion.php":
            self._send(200, VERSION)
        elif path == "/fog/status/getfiles.php":
            if MODE == "nogate":
                self._send(403, "<html><body>Forbidden</body></html>")
            elif ajax and MODE in ("vuln", "other"):
                self._send(200, '["\\"Path is unavailable\\""]')
            else:
                self._send(401 if MODE == "patched" else 200, "Unauthorized")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
