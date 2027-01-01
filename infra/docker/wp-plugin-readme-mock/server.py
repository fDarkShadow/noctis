#!/usr/bin/env python3
"""WordPress plugin readme / asset mock. PRODUCT picks the plugin, VARIANT the shape, PREFIX a sub-directory."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("WPREADME_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "wpdirectorykit")
VARIANT = os.environ.get("VARIANT", "")
PREFIX = os.environ.get("PREFIX", "")

# slug: (readme file, title, last vulnerable version, fixed version)
PRODUCTS = {
    "wpdirectorykit": ("README.txt", "WP Directory Kit", "1.4.0", "1.4.1"),
    "woo-events": ("readme.txt", "WooEvents", "4.1.7", "4.1.8"),
    "foodbook": ("readme.txt", "FoodBook", "4.7.6", "4.7.7"),
    "yext": ("readme.txt", "Yext Plugin", "1.1.3", "1.1.4"),
    "wgpwpp": ("README.txt", "WEDOS Global (CDN Cache & Security)", "1.2.2", "2.0.0"),
    "gsheetconnector-wpforms": ("readme.txt", "GSheetConnector For WPForms", "4.0.0", "4.0.1"),
    "wpfunnels": ("readme.txt", "WPFunnels - Funnel Builder for WooCommerce", "3.6.2", "3.6.3"),
    "salesmanago": ("readme.txt", "SALESmanago & Leadoo", "3.9.0", "3.9.1"),
    "bbp-core": ("readme.txt", "BBP Core - Advanced bbPress Forum Management", "1.4.1", "2.0.0"),
    "wappointment": ("readme.txt", "Appointment Bookings for Zoom GoogleMeet and more - Wappointment", "2.7.6", "2.7.7"),
    "addonify-quick-view": ("readme.txt", "Addonify - Quick View For WooCommerce", "2.0.4", "2.0.5"),
    "fv-all-in-one-seo-pack": ("readme.txt", "FV Simpler SEO", "1.9.6", "1.9.7"),
}


def readme():
    _, title, old, fixed = PRODUCTS[PRODUCT]
    version = old if VULN else fixed
    if VARIANT == "other":
        title = "Some Other Plugin"
    if PRODUCT == "yext" and VULN:
        # the real readme: no numbered tag and no changelog
        return f"=== {title} ===\nStable tag: trunk\n\n== Description ==\nContent.\n"
    if PRODUCT == "bbp-core" and not VULN and VARIANT != "other":
        title = "Forumax \u2013 AI Powered Advanced Community Forum Plugin"
    if PRODUCT == "fv-all-in-one-seo-pack":
        # the real readme: no numbered stable tag
        return f"=== {title} ===\nStable tag: trunk\n\n== Changelog ==\n\n= {version} - 29th April 2025 =\n* Change\n\n= Version 1.9.5 - 3rd November 2023 =\n* Change\n"
    return f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n= v{version} =\n* Change\n"


def home():
    _, _, old, fixed = PRODUCTS[PRODUCT]
    version = old if VULN else fixed
    base = f"{PREFIX}/wp-content/plugins/{PRODUCT}"
    library = f'<script src="{base}/assets/js/swiper.min.js?ver=3.4.1"></script>'
    own = "" if VARIANT == "libs" else f'<link href="{base}/assets/css/{PRODUCT}.css?ver={version}">'
    return (f'<html><head><meta name="generator" content="WordPress 6.8.1">{library}{own}'
            f'<script src="{PREFIX}/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script></head></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _admin_post(self, query):
        """BBP Core approval handler: redirects anonymous callers up to 1.4.1. VARIANT catchall redirects always."""
        acts = VULN and VARIANT != "inactive" and "bbpc_approve_topic_id=" in query
        if acts or VARIANT == "catchall":
            self.send_response(302)
            self.send_header("Location", f"http://{self.headers['Host']}{PREFIX}/wp-admin/admin.php?page=bbp-core")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(200, "")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        asset_only = VARIANT in ("asset", "libs")
        if path == f"{PREFIX}/wp-content/plugins/{PRODUCT}/{PRODUCTS[PRODUCT][0]}" and not asset_only:
            self._send(200, readme())
        elif PRODUCT == "bbp-core" and path == f"{PREFIX}/wp-admin/admin-post.php":
            self._admin_post(query)
        elif path == f"{PREFIX}/" and asset_only:
            self._send(200, home(), "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
