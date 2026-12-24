#!/usr/bin/env python3
"""WP Directorybox Manager: readme.txt, or asset versions on the home page (DBM_SOURCE=assets / libs)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
SOURCE = os.environ.get("DBM_SOURCE", "readme")
BASE = "/wp-content/plugins/wp-directorybox-manager/"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = "2.5" if VULN else "2.6"
        if self.path == BASE + "readme.txt" and SOURCE == "readme":
            return self._send(200, "=== WP Directorybox Manager ===\nStable tag: %s\n" % version, "text/plain")
        if self.path == "/" and SOURCE in ("assets", "libs"):
            tags = '<script src="%sassets/js/markerclusterer.js?ver=2.1.0"></script>' % BASE
            if SOURCE == "assets":
                tags += '<link href="%sassets/css/wp-directorybox-frontend.css?ver=%s">' % (BASE, version)
            return self._send(200, '<html><meta name="generator" content="WordPress 6.7"><script src="/wp-includes/js/a.js?ver=6.7"></script>%s</html>' % tags)
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
