#!/usr/bin/env python3
"""WordPress Diarise theme download.php (CVE-2019-25779)."""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("DIARISE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        if VARIANT == "other":
            return self._send(404, "Not Found")
        if url.path == "/wp-content/themes/diarise/style.css":
            return self._send(200, "/*\nTheme Name: Diarise\nVersion: 1.5.9\n*/", "text/css")
        if VARIANT == "catchall":
            return self._send(200, passwd)
        if url.path == "/wp-content/themes/diarise/download.php":
            name = parse_qs(url.query).get("calendar", [""])[0]
            return self._send(200, passwd if VULN and name == "file:///etc/passwd" else "")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
