#!/usr/bin/env python3
"""ZoloBlocks demo import action (CVE-2025-60161).

ZOLO_MODE: vuln, patched (2.3.12, handler removed), closed (2.3.11, admin-ajax refused), other (plugin absent),
noreadme (2.3.11, readme blocked), old (1.0.6, no demo import action).
"""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ZOLO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/zoloblocks/readme.txt" and MODE not in ("other", "noreadme"):
            ver = {"patched": "2.3.12", "old": "1.0.6"}.get(MODE, "2.3.11")
            return self._send(200, "=== ZoloBlocks - Gutenberg Block Editor Plugin ===\nStable tag: %s\n" % ver)
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "closed":
            return self._send(403, "Forbidden")
        if MODE not in ("vuln", "noreadme") or form.get("action") != ["zolo_demo_import"]:
            return self._send(400, "0", "text/html")
        url = form.get("json_file_url", [""])[0]
        if not url:
            return self._send(200, '{"success":false,"data":"No JSON file URL provided"}', "application/json")
        if url.startswith("http://"):
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except OSError:
                return self._send(200, '{"success":false,"data":"Failed to fetch JSON data"}', "application/json")
        self._send(200, '{"success":false,"data":"Invalid JSON data"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
