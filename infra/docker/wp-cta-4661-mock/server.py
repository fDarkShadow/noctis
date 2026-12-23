#!/usr/bin/env python3
"""WP CTA (CVE-2026-4661): ajax_check column-name SQL injection with a time delay.
CTA_AJAX=off keeps a vulnerable readme while the ajax action is unreachable."""
import os
import re
import time
from base64 import b64decode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("CTA_MODE", "patched") == "vuln"
AJAX = VULN and os.environ.get("CTA_AJAX", "on") == "on"
VERSION = "2.1.0" if VULN else "2.2.0"
README = f"=== WP CTA - Call Now Button ===\nStable tag: {VERSION}\n\nSample plugin readme.\n"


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
        if self.path == "/wp-content/plugins/easy-sticky-sidebar/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path == "/wp-admin/admin-ajax.php" and AJAX and form.get("action") == ["ajax_check"]:
            field = form.get("fildname", [""])[0]
            delay = re.search(r"SELECT SLEEP\((\d+)\)", field)
            if field.startswith("id`=id WHERE ") and delay:
                time.sleep(min(int(delay.group(1)), 10))
            self._send(200, "Success", "text/html")
        else:
            self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
