#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WP_LOT250_MODE", "patched")
PLUGIN = os.environ.get("WP_PLUGIN", "wordform")
READMES = {
    "wordform": ("wordform", "WordForm - Visual Form Builder", {"vuln": "4.1.5", "patched": "4.1.6"}),
    "nexter": ("the-plus-addons-for-block-editor-pro", "Nexter Blocks Pro", {"vuln": "5.0.10", "patched": "5.0.11"}),
}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        slug, title, versions = READMES[PLUGIN]
        mode = "vuln" if MODE in ("vuln", "asset", "libs") else "patched"
        version = versions[mode]
        if self.path == "/wp-content/plugins/%s/readme.txt" % slug and MODE in ("vuln", "patched"):
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        elif self.path == "/":
            name = "js/swiper.min.js?ver=3.4.1" if MODE == "libs" else "js/frontend.min.js?ver=" + version
            tag = '<script src="/wp-content/plugins/%s/assets/%s"></script>' % (slug, name) if MODE in ("asset", "libs") else ""
            self._send(200, '<html><head><meta name="generator" content="WordPress 6.6.2">%s</head></html>' % tag, "text/html")
        else:
            self._send(404, "not found", "text/plain")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
