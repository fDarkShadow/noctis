#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("TILLKIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # modes: vuln (1.0.4) | patched (1.0.5) | subdir (1.0.3 under /wordpress) | otherplugin
        path = self.path.split("?")[0]
        prefix = "/wordpress" if MODE == "subdir" else ""
        if path == prefix + "/wp-content/plugins/tillkit/readme.txt":
            name, version = "TillKit", {"vuln": "1.0.4", "subdir": "1.0.3"}.get(MODE, "1.0.5")
            if MODE == "patched":
                name = "TillKit \u2013 Mobile POS for WooCommerce"
            if MODE == "otherplugin":
                name, version = "Cash Drawer", "1.0.0"
            self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (name, version, version), "text/plain; charset=utf-8")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
