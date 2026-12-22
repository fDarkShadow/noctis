#!/usr/bin/env python3
"""Chamilo LMS session grid mock (CVE-2026-28430).

CHAMILO_MODE: vuln (1.11.32 changelog, filters.custom_dates runs: SLEEP(n) delays the reply twice, as the
count and list queries both carry it), patched (1.11.34 changelog, the value is ignored), noajax (affected
changelog, grid refused), tarpit (fixed changelog, every grid reply is slow whatever the payload).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CHAMILO_MODE", "patched")
PREFIX = os.environ.get("CHAMILO_PREFIX", "")
VERSION = "1.11.32" if MODE in ("vuln", "noajax") else "1.11.34"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == PREFIX + "/index.php":
            self._send(200, '<html><head><meta name="generator" content="Chamilo 1" /></head>'
                            "<body><footer>Powered by Chamilo</footer></body></html>")
        elif path == PREFIX + "/documentation/changelog.html":
            self._send(200, f"<h1>Chamilo&nbsp;Changelog</h1>\n<div><h1>Chamilo {VERSION} - Cassis, 28/02/2026</h1></div>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        url = urlsplit(self.path)
        if url.path != PREFIX + "/main/inc/ajax/model.ajax.php" or parse_qs(url.query).get("a") != ["get_sessions"]:
            return self._send(404, "Not found")
        if MODE == "noajax":
            return self._send(403, "Forbidden")
        if MODE == "tarpit":
            time.sleep(5)
        elif MODE == "vuln" and form.get("list_type") == ["complete"] and form.get("_search") == ["true"]:
            dates = json.loads(form.get("filters", ["{}"])[0]).get("custom_dates", "")
            found = re.search(r"SELECT SLEEP\((\d+)\)", dates)
            if found:
                time.sleep(2 * min(int(found.group(1)), 10))
        self._send(200, '{"page":0,"total":0,"records":0}', "application/json;charset=utf-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
