#!/usr/bin/env python3
"""WordPress mock for CVE-2024-49632 to -49636 (LOT_PRODUCT picks the plugin)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5093_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "other": the readme belongs to another plugin; "underscore": plugin installed as banner_slider;
# "no_token": the front page carries no request token; "escaped": the AJAX reply strips tags
VARIANT = os.environ.get("LOT_VARIANT", "")
NONCE = "3a4d89c134"

# product: (slug, readme file, readme head, stable tag, changelog releases, later release)
PLUGINS = {
    "cwd": ("cwd-3d-image-gallery", "readme.txt",
            "=== CWD 3D Image Gallery ===\nContributors: Coral Web Designs", "1.0", ["1.0"], "1.1"),
    "bpmtm": ("bp-member-type-manager", "readme.txt",
              "\ufeff=== Plugin Name ===\nContributors: Rimon_Habib\n\nBP Member Type Manager", "4.5",
              ["1.0", "1.01"], "1.02"),
    "banner": ("banner-slider", "readme.txt",
               "=== Banner Slider ===\nContributors: manjurul.cis", "4.3", ["1.0", "2.0", "2.1"], "2.2"),
    "agile": ("agile-video-player", "readme.txt",
              "=== Agile Video Player Lite ===\nContributors: woracal", "4.3", ["1.0"], "1.1"),
    "directorypress": ("directorypress", "README.txt",
                       "=== DirectoryPress - Business Directory And Classified Ad Listing ===\n"
                       "Contributors: Designinvento", "3.6.19", ["3.6.19"], "3.6.20"),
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
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, readme, head, stable, releases, later = PLUGINS[PRODUCT]
        if VARIANT == "underscore":
            slug = "banner_slider"
        if not VULN:
            releases = releases + [later]
            if PRODUCT in ("cwd", "directorypress"):
                stable = later
        path = urlsplit(self.path).path
        if path == f"/wp-content/plugins/{slug}/{readme}":
            if VARIANT == "other":
                head, stable, releases = "=== Some Other Plugin ===", "1.0", ["1.0"]
            log = "".join(f"= {r} =\n* Changes\n\n" for r in releases)
            return self._send(200, f"{head}\nStable tag: {stable}\n\n== Changelog ==\n\n{log}", "text/plain")
        if path == "/" and PRODUCT == "directorypress":
            script = ""
            if VARIANT != "no_token":
                settings = json.dumps({"ajaxurl": "/wp-admin/admin-ajax.php", "nonce": NONCE},
                                      separators=(",", ":"))
                script = f"<script>var directorypress_js_instance = {settings};</script>"
            return self._send(200, f"<html><head>{script}</head><body>Home</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(body)
        if (PRODUCT != "directorypress" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php"
                or form.get("action") != ["directorypress_handler_request"]):
            return self._send(400, "0")
        if form.get("dp_ajax_nonce") != [NONCE]:
            return self._send(200, "No Kiddies!")
        value = form.get("hash", [""])[0]
        if not VULN or VARIANT == "escaped":
            value = re.sub(r"<[^>]*>", "", value)
        return self._send(200, json.dumps({"html": "", "hash": value}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
