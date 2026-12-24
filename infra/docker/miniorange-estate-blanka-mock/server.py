#!/usr/bin/env python3
"""WordPress mock for five products: LOT2292_PRODUCT picks the product, LOT2292_MODE the variant."""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("LOT2292_PRODUCT", "wp-event-manager")
MODE = os.environ.get("LOT2292_MODE", "patched")

# slug: (title, vulnerable version, fixed version)
PRODUCTS = {
    "miniorange-discord-integration": ("miniOrange Discord Integration", "2.2.2", "2.2.3"),
    "wp-event-manager": ("WP Event Manager - Events Calendar, Registrations, Sell Tickets with WooCommerce", "3.1.51", "3.2.0"),
    "blog-designer-pro": ("Blog Designer PRO", "3.4.7", "3.4.8"),
    "essential-real-estate": ("Essential Real Estate", "5.2.9", "5.3.0"),
    "blanka-wp": ("Blanka", "1.4", "1.5"),
}
TITLE, VULN, FIXED = PRODUCTS[PRODUCT]
VERSION = FIXED if MODE == "patched" else VULN
BASE = "/wp-content/plugins/%s/" % PRODUCT
NONCE = "0a1b2c3d4e"
# Only the Windows-hosted vulnerable variant resolves the "../" walk of the two include flaws.
INCLUDES = MODE == "vuln" and PRODUCT in ("miniorange-discord-integration", "wp-event-manager")
TARGET = "/../../../../../wp-links-opml"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title></head>\n<body></body>\n</opml>\n'


def home():
    tags = ['<meta name="generator" content="WordPress 6.8.3" />',
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>',
            '<script src="%sassets/vendors/swiper/swiper.min.js?ver=3.4.1"></script>' % BASE]
    if PRODUCT == "essential-real-estate":
        tags.append('<link href="%spublic/assets/packages/star-rating/css/star-rating.min.css?ver=4.1.3" rel="stylesheet">' % BASE)
        tags.append('<script src="%spublic/assets/js/infobox.min.js?ver=1.1.13"></script>' % BASE)
    if PRODUCT == "blog-designer-pro" and MODE != "libs":
        tags.append('<script src="%sjs/designer.js?ver=%s"></script>' % (BASE, VERSION))
    return "<!DOCTYPE html><html><head>%s</head><body>Site</body></html>" % "".join(tags)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        if MODE == "other":
            return self._send(200, "<html><body>Another site</body></html>")
        if MODE == "catchall":
            return self._send(200, OPML, "text/xml")
        if INCLUDES:
            if PRODUCT == "wp-event-manager" and form.get("event_manager_form") == [TARGET]:
                return self._send(200, OPML, "text/xml")
            if (PRODUCT == "miniorange-discord-integration" and query.get("option") == ["oauthredirect"]
                    and query.get("wp_nonce") == [NONCE] and query.get("app_name") == [TARGET]):
                return self._send(200, OPML, "text/xml")
        # Like the fixed release: the application name is ignored and the visitor is sent to the OAuth provider.
        if PRODUCT == "miniorange-discord-integration" and query.get("option") == ["oauthredirect"]:
            self.send_response(302)
            self.send_header("Location", "https://discord.invalid/api/oauth2/authorize")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        if url.path == "/wp-login.php" and PRODUCT == "miniorange-discord-integration":
            return self._send(200, "<script>var custom_nonce = '%s';</script>" % NONCE)
        if PRODUCT == "blanka-wp":
            if url.path == "/wp-content/themes/blanka-wp/style.css":
                return self._send(200, "/*\nTheme Name: Blanka\nAuthor: CocoBasic\nVersion: %s\n*/\n" % VERSION, "text/css")
        elif url.path == BASE + "readme.txt" and PRODUCT != "blog-designer-pro" and MODE != "noreadme":
            return self._send(200, "=== %s ===\r\nContributors: vendor\r\nStable tag: %s\r\n\r\n== Description ==\r\n" % (TITLE, VERSION), "text/plain")
        if url.path == "/":
            return self._send(200, home())
        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self._route(urllib.parse.parse_qs(body))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
