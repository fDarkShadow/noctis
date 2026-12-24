#!/usr/bin/env python3
"""JoomSport readme.txt and the wpjoomsport task include. vuln: Windows-like PHP includes the file; vuln_linux: the include fails; catchall: every page shows an OPML export."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        u = urlparse(self.path)
        opml = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links for Lab</title>\n<dateCreated>Thu, 24 Dec 2026 04:52:01 GMT</dateCreated></head><body></body></opml>'
        if u.path == "/wp-content/plugins/joomsport-sports-league-results-management/readme.txt":
            v = "5.7.2" if MODE in ("vuln", "vuln_linux") else "5.7.4"
            tag = "" if MODE == "catchall" else "Stable tag: %s\n" % v
            return self._send(200, "=== JoomSport - for Sports ===\n" + tag, "text/plain")
        q = parse_qs(u.query)
        if "wpjoomsport" in q:
            task = q.get("task", [""])[0]
            if MODE == "catchall":
                return self._send(200, "<html>" + opml)
            if MODE == "vuln" and task == "/../../../../../../../wp-links-opml":
                return self._send(200, '<html><div class="entry-content">' + opml)
            return self._send(500, "<html><p>There has been a critical error on this website.</p>")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
