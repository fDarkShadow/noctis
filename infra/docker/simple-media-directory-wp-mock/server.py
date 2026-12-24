#!/usr/bin/env python3
"""WordPress with Simple Video Directory (CVE-2024-6809). Modes: vuln, patched, slow."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("SVD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/simple-media-directory/readme.txt":
            version = "1.4.1" if MODE in ("vuln", "slow") else "1.4.3"
            self._send(200, f"=== Simple Video Directory ===\nContributors: x\nStable tag: {version}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
        if self.path != "/wp-admin/admin-ajax.php" or form.get("action") != "qcsmd_upvote_action":
            self._send(400, "0")
            return
        delay = re.search(r"SLEEP\((\d+)\)", unquote_plus(form.get("post_id", "")))
        if MODE == "vuln" and delay:
            time.sleep(int(delay.group(1)))
        elif MODE == "slow":
            time.sleep(6)  # a slow server delays every request alike
        self._send(200, '{"votes":0,"vote_status":"failed","cookies":["noctis"]}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
