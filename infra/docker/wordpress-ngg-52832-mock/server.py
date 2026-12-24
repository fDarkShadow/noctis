#!/usr/bin/env python3
"""NGG Smart Image Search (CVE-2025-52832): search box, result page taking its query from the form, README.txt.

NGG52832_MODE: vuln | patched | version (vulnerable release whose injection does not answer) | other (site without the plugin)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NGG52832_MODE", "patched")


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
        self._handle("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(self.rfile.read(length).decode("utf-8", "replace"))

    def _handle(self, body):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "other":
            self._send(200, "<html><body>Another site</body></html>")
            return
        if path == "/wp-content/plugins/ngg-smart-image-search/README.txt":
            self._send(200, "=== NGG Smart Image Search ===\nStable tag: \t%s\n" % ("3.4.3" if MODE == "patched" else "3.4.1"), "text/plain")
            return
        if path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            host = self.headers.get("Host", "localhost")
            self._send(200, '[{"link":"http:\\/\\/%s\\/gallery-results\\/"}]' % host, "application/json")
            return
        if path == "/":
            self._send(200, "<html><body>Home</body></html>")
            return
        if path == "/gallery-results/":
            sql = parse_qs(body).get("hr_SIS_paging_sql_setup", [""])[0]
            out = ""
            if MODE == "vuln" and "CONCAT(0x6e6f637469732d,1337*3) AS alttext" in sql:
                out = '<div class="hr_at_text">noctis-4011</div>'
            self._send(200, "<html><body>" + out + "</body></html>")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
