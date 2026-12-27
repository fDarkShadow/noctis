#!/usr/bin/env python3
"""WordPress site with one of five plugins (MOCK_PRODUCT). MOCK_VARIANT=vuln|patched.

MOCK_MODE: "other" serves another plugin's readme under the slug, "subdir" installs WordPress
in /wordpress, "inactive" leaves the plugin's AJAX actions unregistered, "noreadme" hides the readme.
"""
import json
import os
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "radio")
MODE = os.environ.get("MOCK_MODE", "")
VULN = os.environ.get("MOCK_VARIANT", "patched") == "vuln"

# product: (slug, readme title, last affected version, fixed version, readme file)
PLUGINS = {
    'spiffy': ('spiffy-calendar', 'Spiffy Calendar', '4.9.7', '4.9.8', 'readme.txt'),
    'brave': ('brave-popup-builder', 'Brave - Create Popup, Optins, Lead Generation, Survey, Sticky Elements & Interactive Content', '0.6.5', '0.6.6', 'readme.txt'),
    'impexp': ('users-customers-import-export-for-wp-woocommerce', 'Export and Import Users and Customers', '2.5.3', '2.5.4', 'readme.txt'),
    'evergreen': ('evergreen-content-poster', 'Evergreen Content Poster - Auto Post and Schedule Your Best Content to Social Media', '1.4.2', '1.4.3', 'README.txt'),
    'radio': ('radio-player', 'Radio Player - Live Shoutcast, Icecast and Any Audio Stream Player for WordPress', '2.0.73', '2.0.74', 'readme.txt'),
}
SLUG, TITLE, OLD, NEW, README = PLUGINS[PRODUCT]
BASE = "/wordpress" if MODE == "subdir" else ""


def readme():
    title = "Some Other Plugin" if MODE == "other" else TITLE
    version = OLD if VULN or MODE == "other" else NEW
    # Spiffy Calendar ships "Stable tag: trunk": only the changelog carries the version.
    tag = "trunk" if PRODUCT == "spiffy" else version
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s (January 2, 2024) =\n\n* Fix.\n" % (title, tag, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "noreadme" and self.path == "%s/wp-content/plugins/%s/%s" % (BASE, SLUG, README):
            return self._send(200, readme(), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != BASE + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        action = form.get("action", "")
        if MODE in ("inactive", "other"):
            return self._send(400, "0")
        if PRODUCT == "evergreen" and action == "is_share_status_save":
            if not VULN:
                return self._json(403, {"success": False, "data": {"message": "Invalid security token."}})
            return self._json(200, {"success": True, "data": {"timestamp": int(time.time()), "ecp_post_id": form.get("id", "")}})
        if PRODUCT == "radio" and action == "radio_player_get_stream_data":
            if not VULN:
                return self._json(200, {"success": False, "data": "Invalid nonce"})
            url = form.get("url", "")
            if url.startswith("http://"):
                try:
                    urllib.request.urlopen(url, timeout=5).read(1024)
                except OSError:
                    pass
            return self._json(200, {"success": True, "data": {"title": ""}})
        self._send(400, "0")

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
