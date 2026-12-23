#!/usr/bin/env python3
"""Duplicator file download mock (CVE-2020-11738), replies copied from the real plugin. WDL_MODE:
vuln (1.3.26: serves /etc/passwd and ../wp-config.php), windows (no /etc/passwd, only wp-config.php),
patched (1.3.28: "Invalid request"), echo (every request returns a passwd file and wp-config settings)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WDL_MODE", "patched")
PASSWD = b"root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
CONFIG = b"<?php\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_USER', 'wp' );\ndefine( 'DB_PASSWORD', 'mock' );\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, PASSWD + CONFIG, "application/octet-stream")
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != "/wp-admin/admin-ajax.php" or query.get("action") != ["duplicator_download"]:
            return self._send(404, b"Not found")
        if MODE == "patched":
            return self._send(200, b"Invalid request")
        name = query.get("file", [""])[0]
        if MODE == "vuln" and name.endswith("../../etc/passwd"):
            return self._send(200, PASSWD, "application/octet-stream")
        if name == "../wp-config.php":
            return self._send(200, CONFIG, "application/octet-stream")
        return self._send(200, b"Invalid installer file name!!")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
