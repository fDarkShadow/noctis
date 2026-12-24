#!/usr/bin/env python3
"""WordPress with Ninja Tables (CVE-2025-2940).

NT_MODE: vuln (5.0.18), patched (5.0.19), absent (plugin not installed) or echo (catch-all server).
"""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("NT_MODE", "patched")
ACTION = "wpf-async-request-5198d2fbe51aebbce20ad69b9ada4d77993bbc77"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}

    def _fetch(self, url):
        if url.startswith(("http://", "https://")):
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except Exception:
                pass

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<pre>" + self.requestline + "</pre>")
        path = urlparse(self.path).path
        if path == "/wp-content/plugins/ninja-tables/readme.txt" and MODE != "absent":
            version = os.environ.get("NT_VERSION", "5.0.18" if MODE == "vuln" else "5.0.19")
            return self._send(200, "=== Ninja Tables – Easy Data Table Builder ===\nStable tag: " + version + "\n", "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if MODE == "echo":
            return self._send(200, "<pre>" + self.requestline + "</pre>")
        if urlparse(self.path).path == "/wp-admin/admin-post.php" and MODE == "vuln" and form.get("action") == ACTION:
            url = form.get("args[url]", "")
            if url and form.get("args[callback]"):
                self._fetch(url + "/")
        # admin-post.php answers an empty 200 for an action nobody registered
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
