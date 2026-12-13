#!/usr/bin/env python3
"""WordPress GRAND Flash Album Gallery news.php want2Read file disclosure mock (no CVE).

FAG_MODE
  vuln      POST /wp-content/plugins/flash-album-gallery/admin/news.php want2Read=../../../../wp-config.php returns a placeholder wp-config.php
  patched   the parameter is ignored
  catchall  every POST answers 200 with the placeholder wp-config.php
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FAG_MODE", "patched")
CONFIG = ("<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wpuser');\n"
          "define('DB_PASSWORD', 'placeholder');\ndefine('AUTH_KEY', 'placeholder');\n")
PATH = "/wp-content/plugins/flash-album-gallery/admin/news.php"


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

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if MODE == "catchall":
            self._send(200, CONFIG)
        elif self.path == PATH:
            want = form.get("want2Read", [""])[0]
            if MODE == "vuln" and want == "../../../../wp-config.php":
                self._send(200, "<html><pre>" + CONFIG + "</pre></html>")
            else:
                self._send(200, "<html>News</html>")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
