#!/usr/bin/env python3
"""BBS e-Franchise branch page (CVE-2016-20072). Modes: vuln (1.1.3, the UNION is evaluated), patched (1.1.4),
blocked (1.1.3 announced, uid ignored), other (no plugin)."""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("BBS20072_MODE", "patched")
COLUMN = "CONCAT(0x6e6f637469732d,1337*3)"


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
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/bbs-e-franchise/readme.txt":
            version = "1.1.4" if MODE == "patched" else "1.1.3"
            return self._send(200, "\ufeff=== BBS e-Franchise ===\nStable tag: 4.6.0\n\n== Changelog ==\n"
                              "= Version %s =\n* fixes\n" % version)
        if url.path != "/":
            return self._send(404, "Not found")
        if query.get("page_id") != ["4"]:
            return self._send(200, '<html><body><a href="/?page_id=4">Shops</a></body></html>', "text/html")
        row = '<form id="franchisesearchform"></form>'
        if MODE == "vuln" and query.get("uid") == ["0 UNION SELECT " + ",".join([COLUMN] * 32)]:
            row = "<h3>noctis-4011</h3>"
        self._send(200, "<html><body>%s</body></html>" % row, "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
