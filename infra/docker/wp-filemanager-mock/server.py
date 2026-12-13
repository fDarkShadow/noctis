#!/usr/bin/env python3
"""wp-FileManager mock — /wordpress/wp-content/plugins/wp-filemanager/incl/libfile.php download action.

WFM_MODE:
  vuln     any requested filename that is wp-config.php returns a sample configuration; others are empty
  patched  the download action refuses with 403
  always   every request returns a page with the DB_* definitions (honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WFM_MODE", "patched")
CONFIG = "<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_USER', 'wpuser');\ndefine('DB_PASSWORD', 'secret');\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "always":
            return self._send(200, CONFIG)
        u = urlsplit(self.path)
        if u.path == "/wordpress/wp-content/plugins/wp-filemanager/incl/libfile.php":
            if MODE != "vuln":
                return self._send(403, "Forbidden")
            q = parse_qs(u.query)
            if q.get("filename", [""])[0] == "wp-config.php":
                return self._send(200, CONFIG)
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
