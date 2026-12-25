#!/usr/bin/env python3
"""Custom Searchable Data Entry System (CVE-2020-36852): vuln sleeps as asked, patched does not, slow delays everything, noreadme."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SDS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = unquote(url.query)
        if url.path.endswith("/custom-searchable-data-entry-system/readme.txt") and MODE != "noreadme":
            version = "1.7.2" if MODE == "patched" else "1.7.1"
            self._send(200, "=== Custom Searchable Data Entry System ===\nStable tag: %s\n" % version, "text/plain")
        elif url.path == "/wp-admin/admin-ajax.php":
            wait = re.search(r"SLEEP\((\d+)\)", query)
            if MODE == "slow":
                time.sleep(5.5)
            elif wait and MODE in ("vuln", "noreadme") and "1 AND 1=0" in query:
                time.sleep(int(wait.group(1)))
            self._send(400, "0")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
