#!/usr/bin/env python3
# Mock for the WordPress Nmedia Users File Uploader plugin readme (version check of the arbitrary file upload).
#
# WPNM_MODE   vuln (default readme says 1.8) | patched (1.9) | other (not the Nmedia uploader readme)
# WPNM_VERSION  stable tag served in the readme, default 1.8 (vuln) / 1.9 (patched)
# WPNM_DIR    install folder, default "/wordpress" ("" = web root); other paths answer 404
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPNM_MODE", "patched")
DIR = os.environ.get("WPNM_DIR", "/wordpress")
VERSION = os.environ.get("WPNM_VERSION", "1.8" if MODE == "vuln" else "1.9")
README = DIR + "/wp-content/plugins/nmedia-user-file-uploader/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path != README:
            self._send(404, "Not found")
        elif MODE == "other":
            self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 1.8\n")
        else:
            self._send(200, "=== Nmedia Users File Uploader ===\nContributors: someone\nTags: assets\nStable tag: %s\n\nUpload files from the front end.\n" % VERSION)

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
