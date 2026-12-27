#!/usr/bin/env python3
# Mock for the MultiVendorX (CVE-2024-24703), LeadConnector (CVE-2024-34378) and Checkout Field Editor Pro (CVE-2024-35658)
# tests. LOT_PRODUCT picks the plugin, LOT_MODE the build, LOT_VARIANT an edge case: readme (route closed, only the readme),
# asset (no readme, version on the assets), libs (only bundled libraries), wpver (assets carry the WordPress version),
# other (a site without the plugin, answering another plugin's readme), catchall (the same reply to every REST route).
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "multivendorx")
VARIANT = os.environ.get("LOT_VARIANT", "")

# product -> (slug, readme name, readme title, vulnerable, fixed)
PLUGINS = {
    "multivendorx": ("dc-woocommerce-multi-vendor", "readme.txt", "MultiVendorX - Multivendor Marketplace", "4.0.25", "4.0.26"),
    "leadconnector": ("leadconnector", "README.txt", "LeadConnector", "1.7", "1.8"),
    "checkout": ("woocommerce-checkout-field-editor-pro", "readme.txt", "Checkout Field Editor for WooCommerce (Pro)",
                 "3.6.2", "3.6.3"),
}
NO_ROUTE = '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        slug, readme, title, vulnerable, fixed = PLUGINS[PRODUCT]
        version = vulnerable if VULN else fixed
        base = f"/wp-content/plugins/{slug}/"
        route = query.get("rest_route", [""])[0]
        if url.path.startswith("/wp-json/"):
            route = url.path[len("/wp-json"):]
        if route:
            open_route = VULN and VARIANT in ("", "catchall")
            options = json.dumps({"api_key": "noctis-mock-secret", "home_url": "http://site.example", "white_label_url": "",
                                  "location_id": ""})
            if PRODUCT == "multivendorx" and route.startswith("/mvx_module/v1/"):
                if open_route and (route == "/mvx_module/v1/modules_count" or VARIANT == "catchall"):
                    return self.reply(200, "59")
            if PRODUCT == "leadconnector" and route.startswith("/lc_public_api/v1/"):
                if VARIANT == "catchall" and VULN:
                    return self.reply(200, options)
                if route == "/lc_public_api/v1/proxy" and VARIANT == "":
                    if not VULN:
                        return self.reply(401, '{"code":"rest_forbidden","data":{"status":401}}')
                    if query.get("endpoint") == ["wp_get_lc_options"]:
                        return self.reply(200, options)
                    return self.reply(200, '{"error":true}')
            return self.reply(404, NO_ROUTE)
        if url.path == base + readme:
            if VARIANT == "other":
                return self.reply(200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            if VARIANT in ("", "readme", "catchall"):
                return self.reply(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if url.path != "/":
            return self.reply(404, "Not found", "text/plain")
        tags = ""
        asset = "public/assets/js/thwcfe-public.min.js"
        if VARIANT == "asset":
            tags = f'<script src="{base}{asset}?ver={version}"></script>'
        elif VARIANT == "libs":
            tags = f'<script src="{base}public/assets/js/select2/select2.min.js?ver=3.5.0"></script>'
        elif VARIANT == "wpver":
            tags = ('<meta name="generator" content="WordPress 3.6.2" />'
                    f'<script src="{base}{asset}?ver=3.6.2"></script>')
        self.reply(200, f"<html><head>{tags}</head><body>Home</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
