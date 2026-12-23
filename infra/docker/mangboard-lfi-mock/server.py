#!/usr/bin/env python3
"""Mang Board file inclusion mock. MANGLFI_MODE: vuln | patched | version | version_patched | echo | theme | other."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MANGLFI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    BOARD = '<div id="mb_top" class="mb-desktop"><div id="free_board" class="mb-board"></div></div>'
    OPML = '<?xml version="1.0"?>\n<opml version="1.0"><body></body></opml>'

    def _host(self):
        return self.headers.get("Host", "localhost")

    def do_GET(self):
        if MODE == "other":
            return self._send(200, self.BOARD + self.OPML)
        if self.path.startswith("/?rest_route=/wp/v2/pages") and MODE in ("vuln", "patched", "echo", "theme"):
            page = [{"link": "http://" + self._host() + "/?page_id=5", "content": {"rendered": self.BOARD}}]
            return self._send(200, json.dumps(page, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if self.path == "/?page_id=5" and MODE in ("vuln", "patched", "echo", "theme"):
            return self._send(200, "<html><body>" + self.BOARD + "</body></html>")
        if self.path == "/wp-content/plugins/mangboard/readme.txt" and MODE != "echo":
            version = "2.4.4" if MODE in ("patched", "version_patched") else "2.4.3"
            return self._send(200, "=== Mang Board===\r\nStable tag: " + version + "\r\n", "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path != "/?page_id=5" or MODE not in ("vuln", "patched", "echo", "theme", "other"):
            return self._send(404, "Not found")
        page = "<html><body>" + self.BOARD
        mode = form.get("mode", [""])[0]
        wanted = form.get(mode + "_type", [""])[0]
        if MODE == "vuln" and wanted == "../../../../../wp-links-opml":
            page += self.OPML
        if MODE == "theme" and wanted == "../../../../../../wp-links-opml":
            page += self.OPML
        if MODE in ("echo", "other"):
            page += self.OPML
        return self._send(200, page + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
