#!/usr/bin/env python3
"""LearnPress (CVE-2024-4434) and Business Directory (CVE-2024-4443) mock.
WP_PRODUCT: learnpress | bdp. WP_MODE: vuln, patched, blocked (vulnerable version, delay never reaches the database),
other (not WordPress). WP_PREFIX installs under a sub-directory."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
import time
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")
PRODUCT = os.environ.get("WP_PRODUCT", "learnpress")
PREFIX = os.environ.get("WP_PREFIX", "")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def _sleep(self, text):
        m = re.search(r"SLEEP\((\d+)\)", text, re.I)
        if MODE == "vuln" and m:
            time.sleep(int(m.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = url.path[len(PREFIX):] if url.path.startswith(PREFIX) else None
        if MODE == "other" or path is None:
            return self._send(404, "Not found")
        patched = MODE == "patched"
        if PRODUCT == "learnpress":
            if path == "/wp-content/plugins/learnpress/readme.txt":
                return self._send(200, "=== LearnPress - WordPress LMS Plugin ===\nStable tag: %s\n"
                                  % ("4.2.6.6" if patched else "4.2.6.5"), "text/plain")
            if path == "/wp-json/lp/v1/courses/archive-course":
                self._sleep(query.get("term_id", [""])[0])
                return self._send(200, '{"status":"success","message":"","data":{"totals":0}}', "application/json")
        else:
            if path == "/wp-content/plugins/business-directory-plugin/README.TXT":
                return self._send(200, "=== Business Directory Plugin - Easy Listing Directories for WordPress ===\n"
                                  "Stable tag: %s\n" % ("6.4.3" if patched else "6.4.2"), "text/plain")
            if path == "/" and query.get("wpbdp_view") == ["search"]:
                self._sleep(" ".join(query))
                return self._send(200, "<html><body>Search Results (0)</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
