#!/usr/bin/env python3
"""Mock of WordPress with Elementor and Background animation blocks for CVE-2025-23948.
MOCK_MODE: vuln, version (flaw not reachable, only the affected version shows), patched (newer release, input refused),
catchall (answers the success marker to every request), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head></head><body></body></opml>\n'
WAVES = '<div class="bab-waves-cont bab-elementor"></div>'

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._route("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._route(self.rfile.read(length).decode("utf-8", "replace"))

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        post = parse_qs(form)
        if url.path == "/wp-content/plugins/background-animation-blocks/readme.txt" and MODE not in ("other", "catchall"):
            version = "2.2.0" if MODE == "patched" else "2.1.5"
            self._send(200, "=== Background animation blocks ===\nStable tag: %s\n" % version, "text/plain")
            return
        if url.path == "/wp-admin/admin-ajax.php" and post.get("action") == ["bab_get_elementor_block"]:
            style = post.get("settings[bab_background_style]", [""])[0]
            if MODE == "catchall":
                self._send(200, OPML + WAVES)
            elif style == "waves" and MODE in ("vuln", "version", "patched"):
                self._send(200, WAVES)
            elif MODE == "vuln" and style == "x/../../../../../../wp-links-opml":
                self._send(200, OPML, "text/xml; charset=UTF-8")
            elif MODE == "other":
                self._send(400, "0")
            else:
                self._send(200, "")
            return
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
