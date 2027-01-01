#!/usr/bin/env python3
"""WordPress plugins of lot 6564 (CVE-2025-66133/6720/6721/6722).

MOCK_PLUGIN  slug of the plugin served
MOCK_MODE    vuln | patched | other (readme of another plugin) | exposed (bitfire: folder listing and config served)
             | catchall (every path answers with the same BitFire-like configuration)
             | catchconfig (bitfire: folder listing, and any bitfire_* config.ini answers, listed or not)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PLUGIN = os.environ.get("MOCK_PLUGIN", "")
MODE = os.environ.get("MOCK_MODE", "patched")
FOLDER = "bitfire_Ab3_xY9zQw"
CONFIG = "[ Web Application Firewall]\nbitfire_enabled = true\nsecret = \"lab-value\"\n"

# slug: (readme file, readme title, contributors, last affected release, first fixed release)
PLUGINS = {
    "gdpr-cookie-consent": ("README.txt", "=== WP Cookie Consent ===", "wplegalpages", "4.0.7", "4.0.8"),
    "mrkv-vchasno-kasa": ("README.txt", "=== MORKVA Vchasno Kasa Integration ===", "bandido, morkva", "1.0.3", "1.0.4"),
    "bitfire": ("readme.txt", "=== BitFire Security - Firewall, WAF ===", "BitSlip6", "4.5.0", "4.6.0"),
}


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
        readme, title, contributors, affected, fixed = PLUGINS[PLUGIN]
        if MODE == "catchall":
            return self._send(200, CONFIG, "text/plain")
        if path == f"/wp-content/plugins/{PLUGIN}/{readme}":
            if MODE == "other":
                title, contributors = "=== Another Plugin ===", "someone"
            version = fixed if MODE == "patched" else affected
            return self._send(200, f"{title}\nContributors: {contributors}\nStable tag: {version}\n\n== Description ==\n", "text/plain")
        if MODE in ("exposed", "catchconfig") and PLUGIN == "bitfire":
            if path == "/wp-content/plugins/":
                return self._send(200, "<html><head><title>Index of /wp-content/plugins</title></head><body>"
                                       f'<a href="bitfire/">bitfire/</a><a href="{FOLDER}/">{FOLDER}/</a></body></html>')
            if path == f"/wp-content/plugins/{FOLDER}/config.ini" or (
                    MODE == "catchconfig" and path.startswith("/wp-content/plugins/bitfire_") and path.endswith("/config.ini")):
                return self._send(200, CONFIG, "text/plain")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
