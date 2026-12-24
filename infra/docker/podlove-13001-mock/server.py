#!/usr/bin/env python3
"""WordPress with Podlove Podcast Publisher 4.5.1 / 4.5.2.

MOCK_VARIANT: noreadme (readme blocked, version only on the front page), other (no Podlove).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PODLOVE_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = os.environ.get("MOCK_VERSION") or ("4.5.1" if MODE == "vuln" else "4.5.2")
        base = "/wp-content/plugins/podlove-podcasting-plugin-for-wordpress"
        if VARIANT == "other":
            self._send(200, "<html><head><title>Blog</title></head></html>") if self.path == "/" else self._send(404, "Not found")
        elif self.path == base + "/readme.txt" and VARIANT != "noreadme":
            self._send(200, "=== Podlove Podcast Publisher ===\nContributors: eteubert\nStable tag: %s\n" % version, "text/plain")
        elif self.path == "/":
            self._send(200, "<link rel='stylesheet' href='%s/css/admin-font.css?ver=%s' />" % (base, version))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
