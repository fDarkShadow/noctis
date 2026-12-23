#!/usr/bin/env python3
"""WordPress mock for the CVE-2026-84753 / 84777 / 84834 / 84847 version tests.

LOT447_PRODUCT picks the plugin, LOT447_MODE (vuln|patched) its release,
LOT447_VARIANT: "subdir" (installed under /blog), "other" (another plugin's readme),
"asset" (no readme, the version only shows on a front-end asset), "libs" (no readme,
only a bundled library and a WordPress core version on the home page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT447_PRODUCT", "")
VULN = os.environ.get("LOT447_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT447_VARIANT", "")
BASE = "/blog" if VARIANT == "subdir" else ""

# product -> (slug, readme file, readme title, affected version, fixed version, asset)
PRODUCTS = {
    'mailmint': ('mail-mint', 'README.txt', '=== Mail Mint - Email Marketing, Newsletter, Email Automation & WooCommerce Emails ===', '1.31.0', '1.31.2', 'assets/frontend/js/frontend.js'),
    'rsssl': ('really-simple-ssl', 'readme.txt', '=== Really Simple Security - Simple and Performant Security (formerly Really Simple SSL)===', '9.8.0', '9.8.1', None),
    'jobsearch': ('wp-jobsearch', 'readme.txt', '=== JobSearch WP Job Board ===', '3.2.0', '3.2.1', 'js/jobsearch-plugin.js'),
    'qem': ('quick-event-manager', 'readme.txt', '=== Quick Event Manager ===', '9.18', '9.19', 'legacy/quick-event-manager.js'),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        slug, readme, title, old, new, asset = PRODUCTS[PRODUCT]
        version = old if VULN else new
        path = urlsplit(self.path).path
        plugin = f"{BASE}/wp-content/plugins/{slug}"
        if path == f"{BASE}/":
            tags = ['<script src="/wp-includes/js/wp-embed.min.js?ver=6.8.1"></script>']
            if VARIANT == "asset" and asset:
                tags.append(f'<script src="{plugin}/{asset}?ver={version}"></script>')
            if VARIANT == "libs":
                tags.append(f'<script src="{plugin}/assets/vendor/select2.min.js?ver=1.0.0"></script>')
                if asset:
                    tags.append(f'<script src="{plugin}/{asset}?ver=6.8.1"></script>')
            return self._send(200, "<html><head>" + "".join(tags) + "</head></html>")
        if path == f"{plugin}/{readme}" and VARIANT not in ("asset", "libs"):
            if VARIANT == "other":
                title = "=== Some Other Plugin ==="
            doc = f"{title}\r\nContributors: someone\r\nStable tag:  {version}\r\n\r\n== Changelog ==\r\n\r\n= {version} =\r\n* x\r\n"
            return self._send(200, doc, "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
