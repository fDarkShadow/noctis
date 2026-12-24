#!/usr/bin/env python3
"""WordPress File Upload readme: vuln 4.24.15 (Stable tag trunk), patched 4.25.0, tagged 4.24.0, other plugin."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WFU_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != os.environ.get("WFU_BASE", "") + "/wp-content/plugins/wp-file-upload/readme.txt":
            return self._send(404, "Not found")
        title = "Contact Form" if MODE == "other" else "Wordpress File Upload"
        top = "4.25.0" if MODE == "patched" else "4.24.15"
        tag = '"trunk"'
        if MODE == "tagged":
            title, top, tag = "Iptanus File Upload", "4.24.0", "4.24.0"
        self._send(200, "=== %s ===\nContributors: nickboss\nStable tag: %s\n\n== Description ==\n\n= 9.9.9 =\n\n"
                        "== Changelog ==\n\n= %s =\n* change\n\n= 4.24.0 =\n* change\n" % (title, tag, top))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
