#!/usr/bin/env python3
"""Mock for the HB Audio Gallery Lite audio-download.php traversal.

HBAUDIO_MODE
  vuln    : file_path=../../../../wp-config.php returns wp-config.php.
  patched : file_path is confined to the audio files (404 otherwise).
  blanket : wp-config.php content for every request.
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HBAUDIO_MODE", "patched")
CONFIG = "<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_USER', 'wp');\ndefine('DB_PASSWORD', 'secret');\n"
SCRIPT = "/wordpress/wp-content/plugins/hb-audio-gallery-lite/gallery/audio-download.php"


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
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            self._send(200, CONFIG)
        elif MODE == "vuln" and path == SCRIPT and parse_qs(query).get("file_path") == ["../../../../wp-config.php"]:
            self._send(200, CONFIG)
        elif MODE == "vuln" and path == SCRIPT:
            self._send(200, "")
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
