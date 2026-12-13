#!/usr/bin/env python3
# Mock for the WordPress Work The Flow File Upload plugin readme (version check of the arbitrary file upload).
#
# WTF_MODE   vuln (default readme says 2.5.2) | patched (2.5.3) | other (not the Work The Flow File Upload readme)
# WTF_VERSION  stable tag served in the readme, default 2.5.2 (vuln) / 2.5.3 (patched)
# WTF_DIR    install folder, default "/wordpress" ("" = web root); other paths answer 404
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WTF_MODE", "patched")
DIR = os.environ.get("WTF_DIR", "/wordpress")
VERSION = os.environ.get("WTF_VERSION", "2.5.2" if MODE == "vuln" else "2.5.3")
README = DIR + "/wp-content/plugins/work-the-flow-file-upload/readme.txt"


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
            self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 2.5.2\n")
        else:
            self._send(200, "=== Work The Flow File Upload ===\nContributors: someone\nTags: assets\nStable tag: %s\n\nUpload and manage assets.\n" % VERSION)

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
