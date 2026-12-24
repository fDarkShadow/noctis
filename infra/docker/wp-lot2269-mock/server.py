#!/usr/bin/env python3
"""WordPress version markers for JobCareer, WPSubscription, User Extra Fields, Upload Files Anywhere and
SUMO Reward Points. PRODUCT picks one; MODE vuln|patched; VARIANT '' (readme.txt or style.css),
'asset' (only the ?ver= of the plugin's script), 'libs' (only bundled libraries), 'other' (nothing of
the product) or 'foreign' (another plugin's readme under the same slug)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
VARIANT = os.environ.get("VARIANT", "")

# product: (slug, readme title, affected version, later version)
PLUGINS = {
    "wpsubscription": ("subscription", "Subscription for WooCommerce - WPSubscription", "1.8.10", "1.8.11"),
    "user-extra-fields": ("wp-user-extra-fields", "User Extra Fields", "17.0", "17.1"),
    "upload-files-anywhere": ("wp-upload-files-anywhere", "Upload Files Anywhere", "2.8", "2.9"),
    "sumo-reward-points": ("rewardsystem", "SUMO Reward Points", "30.7.0", "30.8.0"),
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
        path = self.path.split("?")[0]
        core = '<script src="/wp-includes/js/jquery.js?ver=6.8.1"></script>'
        if VARIANT != "other" and PRODUCT == "jobcareer":
            if path == "/wp-content/themes/jobcareer/style.css":
                ver = "7.3" if VULN else "7.4"
                return self._send(200, f"/*\nTheme Name: JobCareer\nVersion: {ver}\n*/\n", "text/css")
        elif VARIANT != "other" and PRODUCT in PLUGINS:
            slug, title, old, new = PLUGINS[PRODUCT]
            ver = old if VULN else new
            base = f"/wp-content/plugins/{slug}/"
            if VARIANT in ("", "foreign") and path == base + "readme.txt":
                who = "converswp" if VARIANT == "" else "someoneelse"
                return self._send(200, f"=== {title} ===\nContributors: {who}\nStable tag: {ver}\n")
            if VARIANT == "asset":
                name = "wpufa-frontend.js" if PRODUCT == "upload-files-anywhere" else "frontend.js"
                core += f'<script src="{base}assets/js/{name}?ver={ver}"></script>'
            if VARIANT == "libs":
                core += f'<script src="{base}assets/js/select2.min.js?ver=2.1.0"></script>'
                core += f'<script src="{base}vendor/swiper/main.js?ver=8.4.5"></script>'
        if path == "/":
            return self._send(200, f"<html><head>{core}</head><body>WordPress</body></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
