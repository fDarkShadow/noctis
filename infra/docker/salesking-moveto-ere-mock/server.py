#!/usr/bin/env python3
# Mock for the SalesKing (CVE-2024-22157), ERE Recently Viewed (CVE-2024-24797) and MoveTo (CVE-2024-25910,
# CVE-2024-25912, CVE-2024-25911) and Product Catalog Enquiry (CVE-2024-25929) tests. LOT_PRODUCT picks the plugin, LOT_MODE the build, LOT_VARIANT an edge case:
# asset (no readme, version on the assets), libs (only bundled libraries), wpver (assets carry the WordPress
# version), other (a site without the plugin, answering another plugin's readme).
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "moveto")
VARIANT = os.environ.get("LOT_VARIANT", "")

# product -> (slug, readme text before the Stable tag, vulnerable, fixed, asset)
PLUGINS = {
    "catalog": ("woocommerce-catalog-enquiry", "=== Product Catalog Mode For WooCommerce ===\n", "5.0.5", "5.0.6",
                "assets/frontend/js/frontend.js"),
    "salesking": ("salesking", "=== SalesKing ===\n", "1.6.15", "1.6.30", "assets/js/salesking-public.js"),
    "moveto": ("moveto", "=== MoveTo ===\n", "6.2", "6.3", "assets/js/moveto-front.js"),
    "ere": ("ere-recently-viewed",
            "=== Plugin Name ===\nContributors: g5theme\n\n== Description ==\n"
            "ERE Recently Viewed - Essential Real Estate Add-On shows viewed properties.\n", "1.3", "2.1", ""),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        slug, head, vulnerable, fixed, asset = PLUGINS[PRODUCT]
        version = vulnerable if VULN else fixed
        base = f"/wp-content/plugins/{slug}/"
        if path == base + "readme.txt":
            if VARIANT == "other":
                return self.reply(200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            if VARIANT == "":
                return self.reply(200, f"{head}Stable tag: {version}\n", "text/plain")
        if path != "/":
            return self.reply(404, "Not found")
        tags = ""
        if PRODUCT == "ere" and VARIANT != "other":
            sheet = "css/style.min.css" if VULN else "assets/scss/frontend.min.css"
            tags = f"<link rel='stylesheet' href='{base}{sheet}?ver=6.4' />"
        elif VARIANT == "asset":
            tags = f'<script src="{base}{asset}?ver={version}"></script>'
        elif VARIANT == "libs":
            tags = f'<script src="{base}assets/swiper/swiper.min.js?ver=1.2.0"></script>'
        elif VARIANT == "wpver":
            tags = ('<meta name="generator" content="WordPress 6.2" />'
                    f'<script src="{base}{asset}?ver=6.2"></script>')
        self.reply(200, f"<html><head>{tags}</head><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
