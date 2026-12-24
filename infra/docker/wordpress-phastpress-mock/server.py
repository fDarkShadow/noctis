#!/usr/bin/env python3
"""PhastPress phast.php mock for CVE-2025-14388, replies modelled on 3.7 / 3.8 with WordPress 6.8.
Modes (PHAST_MODE): vuln, patched, catchall (same PHP source for every src), other (not the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PHAST_MODE", "patched")
SERVICE = "/wp-content/plugins/phastpress/phast.php"
ALLOWED = ("css", "js", "bmp", "png", "jpg", "jpeg", "gif", "webp", "ico", "svg", "txt")
VERSION_PHP = "<?php\n$wp_version='6.8.3';$wp_db_version=60421;"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other" or url.path != SERVICE:
            return self._send(404, "Not found")
        query = parse_qs(url.query)
        if "src" not in query:
            return self._send(404, "<p>Phast was not able to determine the request parameters.</p>")
        src = urlsplit(query["src"][0])
        if query.get("service") != ["scripts"] or src.netloc != self.headers.get("Host") or src.port is not None:
            return self._send(403, "Unauthorized")
        if MODE == "catchall":
            return self._send(200, VERSION_PHP, "application/javascript")
        decoded = unquote(src.path)
        opened = decoded.split("\0")[0]
        checked = decoded if MODE == "vuln" else opened
        if checked.rsplit(".", 1)[-1].lower() in ALLOWED and opened == "/wp-includes/version.php":
            return self._send(200, VERSION_PHP, "application/javascript")
        self._send(500, "Internal error, see logs")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
