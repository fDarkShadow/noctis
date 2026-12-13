#!/usr/bin/env python3
"""WordPress Google Doc Embedder 2.4.6 mock — libs/pdf.php file traversal (CVE-2012-4915).

libs/pdf.php streams the file named by "file" (relative to the plugin folder) with no
filtering, so ../../../../wp-config.php prints the WordPress configuration.

GDE_MODE:
  vuln      "file" is resolved against the plugin folder: wp-config.php is printed.
  patched   fixed plugin: traversal sequences are rejected.
  blanket   tarpit printing a wp-config.php look-alike on every request.
GDE_DIR   WordPress folder (default ""); other paths answer 404.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GDE_MODE", "patched")
DIR = os.environ.get("GDE_DIR", "").rstrip("/")
SCRIPT = DIR + "/wp-content/plugins/google-document-embedder/libs/pdf.php"
PLUGIN = DIR + "/wp-content/plugins/google-document-embedder/libs"
WP_CONFIG = (
    "<?php\n"
    "define('DB_NAME', 'wordpress');\n"
    "define('DB_USER', 'wpuser');\n"
    "define('DB_PASSWORD', 'not-a-real-secret');\n"
    "define('DB_HOST', 'localhost');\n"
    "$table_prefix = 'wp_';\n"
)
FILES = {DIR + "/wp-config.php": WP_CONFIG}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        f = q.get("file")
        if MODE == "blanket":
            self._send(200, WP_CONFIG, "application/pdf")
        elif MODE == "vuln" and f is not None:
            body = FILES.get(posixpath.normpath(posixpath.join(PLUGIN, f)))
            if body is None:
                self._send(404, "File not found")
            else:
                self._send(200, body, "application/pdf")
        else:
            self._send(403, "Forbidden")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
