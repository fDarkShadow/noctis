#!/usr/bin/env python3
"""Memphis Documents Library traversal mock under /wordpress. MDOCS_MODE: vuln (wp-config.php constants returned
for the ../ path to wp-config.php), patched (404), echo (the constants for every mdocs-img-preview value ->
control suppresses). Values in the mock configuration are placeholders."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("MDOCS_MODE", "patched")
CFG = (b"<?php\ndefine('DB_NAME', 'placeholder');\ndefine('DB_USER', 'placeholder');\n"
       b"define('DB_PASSWORD', 'placeholder');\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        v = q.get("mdocs-img-preview")
        if u.path != "/wordpress/mdocs-posts/" or v is None:
            return self._send(404, "Not found")
        if MODE == "echo" or (MODE == "vuln" and v == "../../../wp-config.php"):
            return self._send(200, CFG)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
