#!/usr/bin/env python3
"""Readme files of the WordPress plugins of lot 5216, shaped like the published ones."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5216_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE") or ("vuln" if VULN else "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product -> (plugin slug, readme title, vulnerable version, fixed version, readme file name)
PLUGINS = {
    "planaday": ("planaday-api", "Planaday API", "11.4", "11.5", "readme.txt"),
    "qlm": ("quick-license-manager", "Quick License Manager", "2.4.15", "2.5.4", "Readme.txt"),
    "pkt1": ("pkt1-centro-de-envios", "PKT1 Centro de envios", "1.2.1", "1.2.2", "readme.txt"),
    "nps": ("nps-computy", "NPS computy", "2.8.0", "2.8.1", "readme.txt"),
    "pingmeter": ("pingmeter-uptime-monitoring", "Pingmeter Uptime Monitoring", "1.0.3", "1.0.4", "readme.txt"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        slug, title, old, new, name = PLUGINS[PRODUCT]
        if urlsplit(self.path).path != f"{PREFIX}/wp-content/plugins/{slug}/{name}":
            return self._send(404, "Not found")
        version = new if MODE == "patched" else old
        if MODE == "other":
            title = "Another Plugin"
        # Planaday API keeps a stale "Stable tag"; NPS computy starts with a byte order mark.
        stable = "6.7" if PRODUCT == "planaday" else version
        bom = "\ufeff" if PRODUCT == "nps" else ""
        readme = f"{bom}=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n\n"
        if MODE != "nochangelog":
            readme += f"= {version} =\n* Fixes\n"
        return self._send(200, readme)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
