#!/usr/bin/env python3
# WordPress mock for the lot 5137 plugin version tests.
# MOCK_PRODUCT: plugin slug. MOCK_MODE: "" | other | subdir.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5137_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# slug -> (readme title, version the affected package's readme announces, later release). The later releases are
# hypothetical: they only exercise the version comparison (no fixed release exists).
PLUGINS = {
    "dyn-business-panel": ("Dyn Business Panel", "1.0.0", "1.0.1"),
    "wp-triggers-lite": ("WP Triggers Lite", "1.0", "2.6"),
    "solidres": ("Solidres - Hotel booking plugin for WordPress", "0.9.4", "0.9.5"),
    "justrows-free": ("JustRows free", "0.2", "0.3"),
    "legull": ("Legull", "1.2.2", "1.2.3"),
}


def readme(slug, vuln):
    title, old, new = PLUGINS[slug]
    version = old if vuln else new
    text = "\ufeff=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (title, version, version)
    return text.replace("\n", "\r\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "<html><body>Not found</body></html>")
            path = path[len("/blog"):]
        if PRODUCT in PLUGINS and path == "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 0.1\n", "text/plain")
            return self._send(200, readme(PRODUCT, VULN), "text/plain; charset=UTF-8")
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
