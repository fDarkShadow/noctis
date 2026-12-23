#!/usr/bin/env python3
"""WordPress with Formidable Charts (CVE-2026-15990): vuln (readme 2.0.1), asset (no readme, ?ver= 2.0.1),
patched (2.0.2), bundled (2.0.2 next to a library
with its own version), other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CHARTS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        version = "2.0.2" if MODE in ("patched", "bundled") else "2.0.1"
        if path == "/wp-content/plugins/formidable-charts/readme.txt" and MODE in ("vuln", "patched"):
            self._send(200, "=== Formidable Charts ===\nStable tag: %s\n" % version, "text/plain")
        elif path == "/":
            link = ""
            if MODE != "other":
                link = ('<script src="/wp-content/plugins/formidable-charts/assets/charts.js?ver=%s"></script>'
                        % version)
            if MODE == "bundled":
                link = '<script src="/wp-content/plugins/formidable-charts/js/vendor/lib.min.js?ver=1.9.1"></script>' + link
            self._send(200, '<html><head><script src="/wp-includes/js/jquery.js?ver=1.2"></script>%s</head></html>' % link)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
