#!/usr/bin/env python3
"""Ebook Store checkout form mock (CVE-2025-7437).

EBS_MODE=vuln writes the posted fields, as JSON, to the path built from md5_nonce, as 5.8012 does; patched does not.
EBS_VERSION sets the announced version, EBS_PHP=off serves written files without running them. No PHP is executed:
a written file that multiplies two numbers answers with the product and is removed.
"""
import json
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("EBS_MODE", "patched") == "vuln"
VERSION = os.environ.get("EBS_VERSION") or ("5.8012" if VULN else "5.8013")
RUN_PHP = os.environ.get("EBS_PHP", "on") != "off"
ROOT = "/var/www/html"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/ebook-store/readme.txt":
            self._send(200, f"=== Ebook Store  ===\nStable tag: {VERSION}\n", "text/plain")
        elif ROOT + path in FILES:
            content = FILES[ROOT + path]
            m = re.search(r"<\?php echo (\d+)\*(\d+); unlink\(__FILE__\);", content)
            if RUN_PHP and m:
                del FILES[ROOT + path]
                self._send(200, content[: content.index("<?php")] + str(int(m[1]) * int(m[2])))
            else:
                self._send(200, content, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if "task=ebook_store_form_input" not in self.path:
            self._send(404, "Not found", "text/plain")
            return
        fields = {k: v[0] for k, v in parse_qs(raw).items()}
        if VULN:
            target = posixpath.normpath("/tmp//ebook_store_form_" + fields.get("md5_nonce", ""))
            FILES[target] = json.dumps(fields, separators=(",", ":")).replace("/", "\\/")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
