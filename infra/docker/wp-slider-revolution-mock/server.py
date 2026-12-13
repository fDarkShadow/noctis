#!/usr/bin/env python3
"""Slider Revolution mock — /wordpress/wp-admin/admin-ajax.php?action=revslider_show_image&img=<path> file download.

WPSR_MODE:
  vuln     img=../wp-config.php returns the config constants, other files a not-found text
  patched  the img parameter is not served (blank 200)
  always   every request returns the config constants (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("WPSR_MODE", "patched")
CONFIG = ("<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wp');\n"
          "define('DB_PASSWORD', 'secret');\ndefine('DB_HOST', 'localhost');\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/wordpress/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "always":
            return self._send(200, CONFIG)
        if MODE == "vuln" and "action=revslider_show_image" in q and "img=" in q:
            img = q.split("img=", 1)[1]
            if img == "../wp-config.php":
                return self._send(200, CONFIG)
            return self._send(200, "File not found: " + img)
        self._send(200, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
