#!/usr/bin/env python3
"""WordPress mock for CVE-2024-30196, -30199, -30200, -30201 and -30428 (MOCK_PRODUCT picks the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("WP_LOT5042_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "other": another plugin's readme under the slug; "trunk": lagging stable tag, newer changelog entry;
# premium plugin: "libs" only libraries on the home page; "wpver" WordPress version hidden, carried by an essb
# asset; "readme" public readme; "stale" readme with an old stable tag; "post" assets on a linked page only
SOURCE = os.environ.get("MOCK_SOURCE", "")

PLUGINS = {
    # product: (slug, readme name, title, vulnerable, fixed, changelog prefix)
    "lister": ("wp-lister-for-amazon", "readme.txt", "WP-Lister Lite for Amazon", "2.6.8", "2.6.9", ""),
    "bear": ("woo-bulk-editor", "readme.txt", "BEAR - Bulk Editor for WooCommerce", "1.1.4.2", "1.1.4.3", ""),
    "smartimport": ("wp-smart-import", "README.txt", "WP Smart Import : Import any XML File to WordPress",
                    "1.0.4", "1.0.5", ""),
    "contest": ("contest-gallery", "readme.txt", "Photo Contest Gallery", "24.0.3", "24.0.4", "V"),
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

    def do_GET(self):
        path = self.path.split("?")[0]
        if PRODUCT == "essb":
            return self._essb(path)
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, readme, title, vuln, fixed, prefix = PLUGINS[PRODUCT]
        if path != f"/wp-content/plugins/{slug}/{readme}":
            return self._send(404, "Not found")
        version = vuln if VULN else fixed
        stable = version
        if SOURCE == "trunk":
            stable = "0.9"
        if SOURCE == "other":
            title = "Another Plugin"
        log = f"\n== Changelog ==\n\n= {prefix}{version} =\n* Release\n"
        self._send(200, f"=== {title} ===\nStable tag: {stable}\n{log}", "text/plain")

    def _essb(self, path):
        base = "/wp-content/plugins/easy-social-share-buttons3"
        version = "9.4" if VULN else "9.5"
        if path == f"{base}/readme.txt" and SOURCE in ("readme", "stale"):
            stable = "9.0" if SOURCE == "stale" else version
            body = f"=== Easy Social Share Buttons for WordPress ===\nStable tag: {stable}\n\n= {version} =\n* Release\n"
            return self._send(200, body, "text/plain")
        if path == "/" and SOURCE == "post":
            return self._send(200, '<html><body><a href="/hello-world/">Hello</a></body></html>')
        if path != ("/hello-world/" if SOURCE == "post" else "/"):
            return self._send(404, "Not found")
        links = [f"{base}/assets/js/essb-libs/swiper.min.js?ver=4.5.1"]
        if SOURCE == "wpver":
            links += [f"{base}/assets/css/essb-animate.css?ver=6.7.1"]
        elif SOURCE not in ("libs", "readme", "stale"):
            links += [f"{base}/assets/css/easy-social-share-buttons.css?ver={version}",
                      f"{base}/lib/modules/share/essb-core.js?ver={version}"]
        tags = "".join(f'<script src="{u}"></script>\n' for u in links)
        self._send(200, f"<html><head>{tags}</head><body>Blog</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
