#!/usr/bin/env python3
"""Video List Manager (CVE-2025-52831): the unchecked video type deletion form and the plugin readme.

VIDEO_LIST_MODE: vuln | patched | version (vulnerable release whose injection does not answer) | other (site without the plugin)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VIDEO_LIST_MODE", "patched")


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
        if path == "/wp-content/plugins/video-list-manager/readme.txt":
            self._send(200, "=== Video List Manager ===\nStable tag: %s\n" % ("1.8" if MODE == "patched" else "1.7"), "text/plain")
            return
        form = parse_qs(body)
        if "tntDelVideoType_Yes" in form:
            found = re.fullmatch(r"-1 AND 1=0 UNION SELECT SLEEP\((\d)\),2,3,4,5,6,7,8,9,10,11,12", form.get("typeID", [""])[0])
            if MODE == "patched":
                self._send(200, "<html><body>Home</body></html>")
                return
            if found and MODE == "vuln":
                time.sleep(int(found.group(1)))
            self._send(500, '<div class="wp-die-message">This type is having videos</div>')
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
