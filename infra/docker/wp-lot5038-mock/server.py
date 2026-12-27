#!/usr/bin/env python3
"""WordPress mock for CVE-2024-29767, -29770, -29774, -29790 and -29791 (MOCK_PRODUCT picks the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("WP_LOT5038_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "home": no readme, version only on the home page; "libs": only bundled libraries on the home page
SOURCE = os.environ.get("MOCK_SOURCE", "")

PLUGINS = {
    # product: (slug, readme name, readme title, contributors, vulnerable, fixed)
    "doneren": ("doneren-met-mollie", "readme.txt", "Plugin Name", "ndijkstra", "2.10.2", "2.10.3"),
    "prettylink": ("pretty-link", "readme.txt",
                   "Pretty Links - Affiliate Links, Link Branding, Link Tracking & Marketing Plugin",
                   "supercleanse, cartpauj", "3.6.2", "3.6.3"),
    "wdk": ("wpdirectorykit", "README.txt", "WP Directory Kit", "listingthemes", "1.2.9", "1.3.0"),
    "squirrly": ("squirrly-seo", "readme.txt", "SEO Plugin by Squirrly SEO", "cifi", "12.3.16", "12.3.17"),
    "noindex": ("bulk-noindex-nofollow-toolkit-by-mad-fish", "readme.txt", "Bulk NoIndex & NoFollow Toolkit",
                "MadFishDigital", "2.01", "2.10"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _home(self, slug, version):
        head = f'<script src="/wp-content/plugins/{slug}/js/jquery-ui.min.js?ver=1.0.1"></script>\n'
        if SOURCE != "libs" and PRODUCT == "wdk":
            head += (f'<link rel="stylesheet" href="/wp-content/plugins/{slug}/public/css/wpdirectorykit-public.css?ver={version}">\n'
                     f'<script src="/wp-content/plugins/{slug}/public/js/wpdirectorykit-public.js?ver={version}"></script>\n')
        if SOURCE != "libs" and PRODUCT == "squirrly":
            head += f"\n<!-- SEO by Squirrly SEO {version} - https://plugin.squirrly.co/ -->\n"
        return f"<html><head>{head}</head><body>Blog</body></html>"

    def do_GET(self):
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, readme, title, contributors, vuln, fixed = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        path = self.path.split("?")[0]
        if path == f"/wp-content/plugins/{slug}/{readme}" and not SOURCE:
            return self._send(200, f"=== {title} ===\nContributors: {contributors}\nTags: mollie, seo\n"
                                   f"Stable tag: {version}\n\nPlugin readme.\n", "text/plain")
        if path == "/":
            return self._send(200, self._home(slug, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
