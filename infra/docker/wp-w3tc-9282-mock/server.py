#!/usr/bin/env python3
"""W3 Total Cache (CVE-2026-9282): f_array read in manual minify mode.
W3TC_MINIFY=off serves a home page without minify files."""
import os
import re
import time
from base64 import b64decode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("W3TC_MODE", "patched") == "vuln"
MODE = os.environ.get("W3TC_MINIFY", "manual")
MINIFY = MODE in ("manual", "query")
VERSION = "2.9.4" if VULN else "2.10.0"
README = f"=== W3 Total Cache ===\nStable tag: {VERSION}\n\nSample plugin readme.\n"
HOME = "<html><head><title>Sample</title>"
if MODE == "query":
    HOME += '<script src="http://localhost/?w3tc_minify=74ab2.default.include.a9aa8f.js"></script>'
elif MINIFY:
    HOME += '<script src="http://localhost/wp-content/cache/minify/74ab2.default.include.a9aa8f.js"></script>'
HOME += "</head><body></body></html>"
FILES = {
    "wp-config-sample.php": "<?php define( 'DB_NAME', 'database_name_here' );",
    "wp-includes/version.php": "<?php $wp_version = '6.7';",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        name = query.get("w3tc_minify", [""])[0]
        if url.path == "/wp-content/plugins/w3-total-cache/readme.txt":
            self._send(200, README)
        elif name:
            if not re.fullmatch(r"74ab2\.default\.include\.[a-f0-9]+\.js", name) or not MINIFY:
                self._send(400, "<h1>400 Bad Request</h1>", "text/html")
                return
            body = "var a=1;"
            if VULN:
                body += "".join(FILES.get(f, "") for f in query.get("f_array[]", []))
            self._send(200, body, "application/x-javascript")
        else:
            self._send(200, HOME, "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
