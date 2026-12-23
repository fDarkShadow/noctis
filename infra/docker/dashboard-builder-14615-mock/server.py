#!/usr/bin/env python3
"""DASHBOARD BUILDER plugin readme (CVE-2025-14615). Modes: vuln, patched, old_title (1.5.0, former readme title)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DASHBOARD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        if self.path == "/wp-content/plugins/dashboard-builder/readme.txt":
            version = "1.5.8" if MODE == "patched" else "1.5.7"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (("DASHBOARDBUILDER", "1.5.0") if MODE == "old_title" else ("DASHBOARD BUILDER - WordPress plugin for Charts and Graphs", version)), "text/plain")
        return self._send(200 if self.path == "/" else 404, "<title>blog</title>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
