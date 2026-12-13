#!/usr/bin/env python3
"""WordPress Count per Day plugin ajax.php mock (no CVE).

CPD_MODE
  vuln     3.2.5: ajax.php?f=count without a time answers an empty 403
  patched  3.2.6+: the same refusal prints "wrong request"
  blanket  every URL answers an empty 403 (WAF-like), the plugin path included, readme.txt too
  waf      the plugin name is blocked by name: empty 403 on every count-per-day URL, readme.txt included
CPD_DIR    WordPress folder, default "" (web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CPD_MODE", "patched")
DIR = os.environ.get("CPD_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "blanket":
            return self._send(403, "")
        if MODE == "waf" and "count-per-day" in u.path:
            return self._send(403, "")
        if u.path == DIR + "/wp-content/plugins/count-per-day/ajax.php":
            return self._send(403, "" if MODE == "vuln" else "wrong request")
        if u.path == DIR + "/wp-content/plugins/count-per-day/readme.txt":
            return self._send(200, "=== Count per Day ===\nStable tag: %s\n" % ("3.2.5" if MODE == "vuln" else "3.2.6"))
        self._send(404, "<html>Not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
