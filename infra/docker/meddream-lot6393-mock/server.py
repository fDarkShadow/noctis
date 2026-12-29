#!/usr/bin/env python3
"""MedDream PACS Premium login page and cecho.php (CVE-2025-24485, CVE-2025-58093/4/5).

The cecho.php reply wording comes from TALOS-2025-2177.
MEDDREAM_MODE: vuln | patched (newer release, cecho.php asks for a login) | other (another product with the same
paths and login form) | catchall (repeats every request).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDDREAM_MODE", "patched")
NAMES = {
    "vuln": "MedDream PACS Premium 7.3.6.870",
    "patched": "MedDream PACS Premium 7.7.0.900",
    "other": "Acme Imaging 7.3.6.870",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, "<p>You requested " + unquote(self.path) + "</p>")
        if path == "/Pacs/login.php":
            return self._send(200, "<form method='post' action='authenticate.php'><input name='formUsername'></form>"
                              "<SMALL> " + NAMES[MODE] + " </SMALL>")
        if path == "/Pacs/cecho.php":
            if MODE == "patched":
                return self._send(302, "", [("Location", "login.php")])
            return self._send(200, "<font color=red>Failed to open Dicom association: Connection refused</font><br>")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
