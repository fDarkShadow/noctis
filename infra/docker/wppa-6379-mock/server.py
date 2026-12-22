#!/usr/bin/env python3
"""WP Photo Album Plus supersearch mock (CVE-2026-6379). vuln sleeps as injected, patched does not, slow delays every reply."""
import os
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WPPA6379_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path != "/wp-admin/admin-ajax.php" or form.get("action") != ["wppa"]:
            return self._send(404, "Not found")
        sleep = re.search(r"SLEEP\((\d)\)", form.get("wppa-supersearch", [""])[0])
        if MODE == "vuln" and sleep:
            time.sleep(int(sleep[1]))
        elif MODE == "slow":
            time.sleep(3)
        self._send(200, '{"html":"<svg id=\\"wppa-ajax-spin-1\\" class=\\"wppa-ajax-spin\\"></svg>"}', "application/json")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
