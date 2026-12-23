#!/usr/bin/env python3
"""iTop pages/exec.php mock (CVE-2026-34741).

ITOP_MODE:   vuln | patched
ITOP_PREFIX: sub-directory iTop is installed in, e.g. /itop
ITOP_VARIANT: "" | empty (answers every exec.php request with an empty 200: not iTop)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("ITOP_MODE", "patched") == "vuln"
PREFIX = os.environ.get("ITOP_PREFIX", "")
VARIANT = os.environ.get("ITOP_VARIANT", "")
REFUSED = b"Wrong module, page name or environment..."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PREFIX + "/pages/exec.php":
            return self._send(404, b"Not found")
        if VARIANT == "empty":
            return self._send(200, b"")
        q = parse_qs(url.query)
        module = q.get("exec_module", [""])[0]
        page = q.get("exec_page", [""])[0]
        if module == "dictionaries" and page == "languages.php" and VULN:
            return self._send(200, b"")
        self._send(200, REFUSED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
