#!/usr/bin/env python3
"""WordPress plugin readme.txt mock. LOT5112_PRODUCT picks the plugin, LOT5112_VARIANT=other serves
another plugin's readme at the same path,
LOT5112_VARIANT=trunk a readme whose stable tag is "trunk"."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT5112_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT5112_PRODUCT", "")
VARIANT = os.environ.get("LOT5112_VARIANT", "")
PRODUCTS = {
    # key: (slug, name, contributor, last affected version, later version)
    "amr": ("amr-shortcodes", "amr shortcodes", "anmari", "1.7", "1.8"),
    "lgpd": ("lgpd-framework", "LGPD Framework", "Data443", "2.0.2", "2.2.2"),
    "explara": ("explara-events", "Explara Events", "explara2017", "0.1.3", "0.1.4"),
    "ai": ("ai-responsive-gallery-album", "AI Responsive Gallery Album", "augustinfotech", "1.4", "1.5"),
    "leadboxer": ("leadboxer", "LeadBoxer", "LeadBoxer", "1.3", "1.4"),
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
        entry = PRODUCTS.get(PRODUCT)
        if entry and self.path == f"/wp-content/plugins/{entry[0]}/readme.txt":
            _, name, contributor, affected, later = entry
            if VARIANT == "other":
                name, contributor = "Some Other Plugin", "someone"
            version = affected if VULN else later
            if VARIANT == "trunk":
                self._send(200, f"=== {name} ===\r\nContributors: {contributor}\r\nStable tag: trunk\r\n"
                                f"== Changelog ==\r\n= 1.0 =\r\n= Version {version} =\r\n")
                return
            self._send(200, f"=== {name} ===\r\nContributors: {contributor}\r\nStable tag: \t{version}\r\n")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
