#!/usr/bin/env python3
# Mock WordPress with the plugins of CVE-2026-54824, -54832, -54834 and -54835.
# WP367_MODE=vuln|patched|other|catchall ; GUTENVERSE_ROUTE=blocked denies the REST route on a vulnerable version.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WP367_MODE", "patched")
BLOCKED = os.environ.get("GUTENVERSE_ROUTE") == "blocked"
PLUGINS = {
    "quick-adsense-reloaded": ("Quads Ads Manager for Google AdSense", "3.0.3", "3.0.4"),
    "gutenverse-companion": ("Gutenverse Companion", "2.5.0", "2.5.1"),
    "object-cache-4-everyone": ("Object Cache 4 everyone", "2.3.2", "2.3.3"),
    "food-and-drink-menu": ("Five Star Restaurant Menu and Food Ordering", "2.5.2", "2.6.0"),
}
SETTINGS = '{"site_logo":"","site_favicon":"","site_name":"Mock","site_desc":""}'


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
        if MODE == "catchall":
            return self._send(200, SETTINGS, "application/json")
        for slug, (title, old, new) in PLUGINS.items():
            if self.path == f"/wp-content/plugins/{slug}/readme.txt":
                version = new if MODE == "patched" else old
                if MODE == "other":
                    title = "Some Other Plugin"
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n")
        self._send(404, "Not found")

    def do_POST(self):
        if MODE == "catchall":
            return self._send(200, SETTINGS, "application/json")
        if self.path != "/?rest_route=/gutenverse-companion/v1/save/site-settings" or MODE == "other":
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if MODE == "vuln" and not BLOCKED:
            return self._send(200, SETTINGS, "application/json")
        self._send(403, '{"code":"forbidden_permission","message":"Forbidden Access","data":{"status":403}}',
                   "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
