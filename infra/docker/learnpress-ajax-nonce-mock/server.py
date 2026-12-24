#!/usr/bin/env python3
"""LearnPress mock for CVE-2025-66054 (lp/v1/load_content_via_ajax).
Modes (LEARNPRESS_AJAX_MODE): vuln, patched, noroute (vulnerable release, the route does not answer),
catchall (fixed readme, the vulnerable reply to every POST), other (not WordPress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("LEARNPRESS_AJAX_MODE", "patched")
VERSION = "4.3.0" if MODE in ("patched", "catchall") else "4.2.9.4"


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
        if MODE != "other" and self.path == "/wp-content/plugins/learnpress/readme.txt":
            self._send(200, "=== LearnPress - WordPress LMS Plugin ===\nStable tag: %s\n" % VERSION, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        ok = '{"status":"error","message":"Error: params invalid!","data":{}}'
        if MODE == "catchall":
            self._send(200, ok, "application/json")
        elif self.path == "/wp-json/lp/v1/load_content_via_ajax" and MODE == "vuln":
            self._send(200, ok, "application/json")
        elif self.path == "/wp-json/lp/v1/load_content_via_ajax" and MODE == "patched":
            self._send(200, '{"status":"error","message":"Error: invalid nonce!","data":{}}', "application/json")
        else:
            self._send(404, '{"code":"rest_no_route"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
