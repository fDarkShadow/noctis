#!/usr/bin/env python3
# Readme of three WordPress plugins (TC Testimonials, WP Visitor Statistics, SensorPress).
# MOCK_PRODUCT: tc | wsm | sensor. MOCK_VARIANT: "" | subdir (WordPress under /blog) | other (another plugin's readme).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("WP_MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "tc")
VARIANT = os.environ.get("MOCK_VARIANT", "")

# slug, readme file name, title line, affected release, later release
PLUGINS = {
    "tc": ("tc-testimonial", "readme.txt", "TC Testimonials", "1.1.1", "1.1.2"),
    "wsm": ("wp-stats-manager", "readme.txt", "WP Visitor Statistics (Real Time Traffic)", "8.2", "8.3"),
    "sensor": ("sensorpress-uptime-monitoring", "README.txt", "SensorPress", "1.0", "1.1"),
}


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
        slug, readme, title, old, new = PLUGINS[PRODUCT]
        base = "/blog" if VARIANT == "subdir" else ""
        if self.path == f"{base}/wp-content/plugins/{slug}/{readme}":
            if VARIANT == "other":
                title = "Another Plugin"
            return self._send(200, f"\ufeff=== {title} ===\nContributors: mock\nStable tag: {old if VULN else new}\n")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
