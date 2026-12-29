#!/usr/bin/env python3
"""WordPress mock for the FULL - Cliente, Social Auto Poster, VForm, The Events Calendar and LiquidPoll
version feeds (MOCK_PRODUCT).

MOCK_MODE: vuln | patched | other (WordPress without the plugin) | catchall (echoes every request)
           | asset (affected, no readme) | libs (only bundled libraries)
           | corever (affected release, but the asset carries the WordPress version).
MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "full")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product: (slug, readme title, affected version, fixed version, public asset)
PRODUCTS = {
    "full": ("full-customer", "FULL - Cliente", "3.1.12", "3.1.13",
        "app/assets/css/secret-coupon.css"),
    "social": ("social-auto-poster", "Social Auto Poster", "5.3.14", "5.3.15",
        "includes/css/style-public.css"),
    "vform": ("v-form", "Lifetime free Drag & Drop Contact Form Builder for WordPress VForm", "2.1.5", "2.1.6",
        "assets/css/style.css"),
    "tec": ("the-events-calendar", "The Events Calendar", "6.6.3", "6.6.4",
        "src/resources/css/views-skeleton.min.css"),
    "poll": ("wp-poll", "LiquidPoll - Polls, Surveys, NPS and Feedback Reviews", "3.3.78", "3.3.79",
        "assets/front/css/style.css"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        slug, title, old, new, asset = PRODUCTS[PRODUCT]
        if MODE == "catchall":
            echo = html.escape(unquote(self.path))
            return self._send(200, f"<html>{title} Stable tag: {old} {echo}</html>")
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        installed = MODE != "other"
        version = {"patched": new, "corever": "3.7.1"}.get(MODE, old)
        if path == f"/wp-content/plugins/{slug}/readme.txt" and installed and MODE not in ("asset", "libs", "corever"):
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if path == "/":
            tags = ('<script src="/wp-includes/js/%s?ver=3.7.1"></script>'
                    % ("wp-embed.min.js" if MODE == "corever" else "jquery/jquery.min.js"))
            if installed:
                base = f"{PREFIX}/wp-content/plugins/{slug}"
                tags += f'<script src="{base}/vendor/select2.min.js?ver=4.0.13"></script>'
                tags += f'<script src="{base}/common/build/js/tribe-common.js?ver=6.0.1"></script>'
                if MODE != "libs":
                    tags += f'<link href="{base}/{asset}?ver={version}" />'
            return self._send(200, f"<html><head>{tags}</head><body>A WordPress site</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
