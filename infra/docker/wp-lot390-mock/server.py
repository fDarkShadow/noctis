#!/usr/bin/env python3
"""WordPress mock for five plugins: LOT390_PRODUCT picks the plugin, LOT390_MODE the variant."""
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("LOT390_PRODUCT", "ziina")
MODE = os.environ.get("LOT390_MODE", "patched")

# slug: (readme title, vulnerable version, fixed version, BOM, changelog heading)
PLUGINS = {
    "thrive-quiz-builder": ("Thrive Quiz Builder", "10.9.3.0", "10.9.3.1", False, "== Changelog =="),
    "miniorange-discord-integration": ("miniOrange Discord Integration", "2.2.4", "2.2.5", True, "==Changelog=="),
    "woo-paypal-gateway": ("Payment Gateway for PayPal on WooCommerce", "9.1.4", "9.1.5", False, "== Changelog =="),
    "ziina": ("Ziina", "1.2.21", "1.2.22", False, "== Changelog =="),
    "wpdm-premium-packages": ("Premium Packages - Sell Digital Products Securely", "6.2.0", "7.0.0", False, "== Changelog =="),
}
TITLE, VULN, FIXED, BOM, HEADING = PLUGINS[PRODUCT]
VERSION = FIXED if MODE == "patched" or MODE.endswith("_fixed") else VULN
MODE = MODE.removesuffix("_fixed")
BASE = "/wp-content/plugins/%s/" % PRODUCT


def readme():
    text = "%s=== %s ===\r\nContributors: vendor\r\nStable tag: %s\r\n\r\n%s\r\n= %s =\r\n* Changes.\r\n" % (
        "\ufeff" if BOM else "", TITLE, VERSION, HEADING, VERSION)
    return text


def home():
    tags = ['<meta name="generator" content="WordPress 6.8.1" />',
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>',
            '<script src="/wp-content/themes/hello/assets/theme.js?ver=99.0.0"></script>',
            '<script src="%sassets/lib/select2.min.js?ver=4.0.13"></script>' % BASE,
            '<script src="%sthrive-dashboard/js/dist/frontend.min.js?ver=10.9.3"></script>' % BASE]
    if MODE == "libs":
        tags.append('<script src="%sassets/js/unversioned.js?ver=6.8.1"></script>' % BASE)
        tags = tags[1:]
    if PRODUCT == "thrive-quiz-builder" and MODE != "libs":
        tags.append('<link href="%stcb-bridge/assets/css/x.css?ver=1.0.0" rel="stylesheet">' % BASE)
        tags.append('<script src="%sassets/js/tqb-frontend.min.js?ver=%s"></script>' % (BASE, VERSION))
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

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html><body>Another site</body></html>")
        if path == BASE + "readme.txt" and MODE not in ("noreadme", "libs"):
            return self._send(200, readme(), "text/plain")
        if path == "/":
            return self._send(200, home())
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if MODE == "catchall":
            return self._send(200, '{"message":"Webhook processed successfully"}', "application/json")
        if PRODUCT != "ziina" or MODE in ("other", "noroute") or query.get("rest_route") != ["/ziina-webhook/handler"]:
            return self._send(404, "Not found")
        try:
            json.loads(body)
        except ValueError:
            return self._send(400, '{"code":"rest_invalid_json","message":"Invalid JSON body passed."}', "application/json")
        signature = self.headers.get("X-Hmac-Signature")
        if signature is None and MODE != "patched":
            if MODE == "emptybody":
                return self._send(200, "", "application/json")
            return self._send(200, '{"message":"Webhook processed successfully"}', "application/json")
        message = "Missing or invalid signature" if MODE == "patched" else "Missing signature"
        self._send(400, '{"code":"Invalid signature","message":"%s","data":{"status":400}}' % message, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
