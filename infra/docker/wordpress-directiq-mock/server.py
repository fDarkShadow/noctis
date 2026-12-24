#!/usr/bin/env python3
"""DirectIQ Email Marketing (CVE-2025-52829): the open form removal action and the plugin readme.

DIRECTIQ_MODE: vuln | patched | version (vulnerable release whose injection does not answer) | other (site without the plugin)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DIRECTIQ_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(self.rfile.read(length).decode("utf-8", "replace"))

    def _handle(self, body):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "other":
            self._send(200, "<html><body>Another site</body></html>")
            return
        if path == "/wp-content/plugins/directiq-wp/readme.txt":
            self._send(200, "=== DirectIQ Email Marketing ===\nStable tag: %s\n" % ("2.1" if MODE == "patched" else "5.9"), "text/plain")
            return
        form = parse_qs(body)
        if path == "/wp-admin/admin-ajax.php" and form.get("action") == ["diq_multiple_short_code_remove"]:
            value = form.get("rec_checked_id[]", [""])[0]
            found = re.fullmatch(r"NULL\) OR \(SELECT s FROM \(SELECT SLEEP\((\d)\) AS s\) x\)=99-- -", value)
            if found and MODE == "vuln":
                time.sleep(int(found.group(1)))
            self._send(200, '{"status":1}', "application/json")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
