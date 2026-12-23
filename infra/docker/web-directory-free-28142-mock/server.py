#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("WDF_MODE", "patched")
README = "=== Web Directory Free ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Changes.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        prefix = "/blog" if MODE == "subdir" else ""
        if url.path == prefix + "/wp-content/plugins/web-directory-free/readme.txt":
            version = "2.0.2" if MODE in ("patched", "catchall", "slow") else "1.7.13"
            text = README % (version, version)
            if MODE == "other":
                text = "=== Some Other Plugin ===\nStable tag: 1.0\n"
            return self._send(200, text)
        if url.path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            if MODE in ("noajax", "patched", "other"):
                return self._send(400, "0")
            m = re.search(r"SLEEP\((\d+)\)", form.get("levels[0]", [""])[0])
            if MODE == "vuln" and m:
                time.sleep(int(m[1]))
            if MODE == "slow":
                time.sleep(6)
            return self._send(200, '{"html":"<div class=w2dc-controller></div>"}')
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
