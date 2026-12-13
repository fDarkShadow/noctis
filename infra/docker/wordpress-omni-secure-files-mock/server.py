#!/usr/bin/env python3
# Mock for the WordPress Omni Secure Files plugin readme (version check of the arbitrary file upload).
#
# OSF_MODE   vuln (default readme says 0.1.13) | patched (0.1.14) | other (not the Omni Secure Files readme)
# OSF_VERSION  stable tag served in the readme, default 0.1.13 (vuln) / 0.1.14 (patched)
# OSF_DIR    install folder, default "/wordpress" ("" = web root); other paths answer 404
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OSF_MODE", "patched")
DIR = os.environ.get("OSF_DIR", "/wordpress")
VERSION = os.environ.get("OSF_VERSION", "0.1.13" if MODE == "vuln" else "0.1.14")
README = DIR + "/wp-content/plugins/omni-secure-files/readme.txt"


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
            self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 0.1.13\n")
        else:
            self._send(200, "=== Omni Secure Files ===\nContributors: someone\nTags: assets\nStable tag: %s\n\nUpload and manage assets.\n" % VERSION)

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
