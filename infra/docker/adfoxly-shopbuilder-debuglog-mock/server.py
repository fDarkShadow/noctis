#!/usr/bin/env python3
"""WordPress mock for AdFoxly, ShopBuilder and Debug Log Manager Tool.

PLUGINS_MODE: vuln, patched, version (probes blocked, affected readme only), inactive (affected readme,
no handler registered), catchall (same reply to everything).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PLUGINS_MODE", "patched")
LOG_LINE = "[27-Dec-2026 21:49:46 UTC] x\n"

READMES = {
    "debug-log-config-tool/readme.txt": ("WP Debug Log - Configuration Tool", "1.4.5", "1.5"),
    "shopbuilder/README.txt": ("ShopBuilder - Elementor WooCommerce Builder Addons", "2.1.8", "2.1.9"),
    "adfoxly/README.txt": ("AdFoxly - Ad Manager, AdSense Ads & Ads.txt", "1.7.91", "1.8.6"),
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
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, "false" if self.command == "POST" else LOG_LINE)
        for suffix, (title, affected, fixed) in READMES.items():
            if path == "/wp-content/plugins/" + suffix:
                version = fixed if MODE == "patched" else affected
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n")
        # The log of an older release can stay behind after the update.
        if path == "/wp-content/debug.log" and MODE in ("vuln", "patched"):
            return self._send(200, LOG_LINE)
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self.do_GET()
        if url.path == "/wp-admin/admin-ajax.php":
            action = form.get("action", [""])[0]
            if action == "adfoxly_place_name_availability" and MODE == "vuln":
                return self._send(200, "false")
            if MODE == "version":
                return self._send(403, "Forbidden")
            return self._send(400, "0")
        if parse_qs(url.query).get("rest_route") == ["/rtsb/v1/compare/add_to_list"]:
            if MODE == "vuln":
                body = '{"success":true,"data":{"item_count":1,"list_html":"<div class=\\"rtsb-compare-wrap\\"></div>"}}'
                return self._send(200, body, "application/json")
            if MODE == "patched":
                return self._send(401, '{"code":"rest_forbidden"}', "application/json")
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
