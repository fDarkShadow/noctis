#!/usr/bin/env python3
"""Content No Cache AJAX action mock (CVE-2025-28993).

CNC_MODE: vuln (0.1.4: the id names a function that is called), patched (0.1.5: only numeric ids do something),
blocked (0.1.4 but admin-ajax.php answers 403), catchall (every request prints the PHP credits page, no plugin),
other (the readme.txt belongs to another plugin, no AJAX action). CNC_PREFIX: WordPress sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CNC_MODE", "patched")
PREFIX = os.environ.get("CNC_PREFIX", "")
VERSION = "0.1.5" if MODE == "patched" else "0.1.4"
CREDITS = "<!DOCTYPE html><html><body><h1>PHP Credits</h1><table><tr class=\"h\"><th>PHP Group</th></tr></table></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, CREDITS)
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/content-no-cache/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else "Content No Cache | Serve uncached partial content"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, VERSION), "text/plain")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if MODE == "catchall":
            return self._send(200, CREDITS)
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php" or MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if MODE == "blocked":
            return self._send(403, "Forbidden", "text/plain")
        if form.get("action") != ["eos_dyn_get_content"]:
            return self._send(400, "0")
        if MODE == "vuln" and form.get("id") == ["phpcredits"]:
            return self._send(200, CREDITS)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
