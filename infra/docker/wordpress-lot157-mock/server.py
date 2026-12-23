#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LOT157_MODE", "patched")

PLUGINS = {
    "faq-builder-ays": ("README.txt", "FAQ Builder AYS", "1.8.4", "1.8.5"),
    "wc-multivendor-marketplace": ("readme.txt", "WCFM Marketplace - Multivendor Marketplace for WooCommerce", "3.8.1", "3.8.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        for slug, (readme, title, vuln, fixed) in PLUGINS.items():
            if self.path == "/wp-content/plugins/%s/%s" % (slug, readme):
                if MODE == "other":
                    return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
                version = vuln if MODE == "vuln" else fixed
                return self._send(200, "\ufeff=== %s ===\nContributors: x\nStable tag: %s\n" % (title, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
