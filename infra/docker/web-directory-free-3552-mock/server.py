#!/usr/bin/env python3
"""Web Directory Free mock for CVE-2024-3552.

MOCK_MODE: vuln (1.6.9, flaw present), patched (1.7.0), blocked (vulnerable version, the plugin request answers 403),
slow (patched, every plugin request takes 6 s), absent (plugin not installed), reflect (the request is echoed back).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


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

    def _handle(self):
        url = urlsplit(self.path)
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "reflect":
            return self._send(200, self.path + "\n" + data)
        if MODE == "absent":
            return self._send(404, "Not found")
        version = "1.7.0" if MODE in ("patched", "slow") else "1.6.9"
        if url.path == "/wp-content/plugins/web-directory-free/readme.txt":
            return self._send(200, "=== Web Directory Free ===\nStable tag: " + version + "\n\n== Changelog ==\n\n= " + version + " =\n")
        form = parse_qs(data)
        if url.path != "/wp-admin/admin-ajax.php" or form.get("action") != ["w2dc_get_map_marker_info"]:
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if MODE == "slow":
            time.sleep(6)
        sleep = re.search(r"SELECT SLEEP\((\d+)\)", form.get("locations_ids[]", [""])[0])
        if MODE == "vuln" and sleep:
            time.sleep(min(int(sleep.group(1)), 10))
        self._send(200, "[]", "text/html")

    do_GET = _handle
    do_POST = _handle


if __name__ == "__main__":
    serve(Handler, Server)
