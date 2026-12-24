#!/usr/bin/env python3
"""Mock for CVE-2025-1661 (HUSKY), 1562 (FunnelKit Automations), 1638 (Alloggio) and 1671 (Academist).

LOT2033_PRODUCT picks the product, LOT2033_MODE vuln|patched, LOT2033_VARIANT another behaviour.
 Variant "localized" answers in Danish. LOT2033_VERSION overrides the theme version.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT2033_PRODUCT", "")
VULN = os.environ.get("LOT2033_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2033_VARIANT", "")
NONCE = "7ce289c202"
TEMPLATES = "/var/www/html/wp-content/plugins/woocommerce-products-filter/ext/by_text/views/templates/"
THEMES = {
    "alloggio": ("Alloggio", "2.0", "2.1"),
    "academist": ("Academist", "1.12", "1.2"),
}
READMES = {
    "husky": ("woocommerce-products-filter", "HUSKY - Products Filter Professional for WooCommerce",
              "1.3.6.5", "1.3.6.6"),
    "funnelkit": ("wp-marketing-automations",
                  "FunnelKit Automations - Email Marketing Automation and CRM for WordPress & WooCommerce",
                  "3.5.3", "3.6.0"),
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
        if PRODUCT in READMES:
            slug, name, old, new = READMES[PRODUCT]
            if VARIANT == "other":
                name = "Another Plugin"
            if path == "/wp-content/plugins/%s/readme.txt" % slug and VARIANT != "noreadme":
                version = old if VULN else new
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
        if PRODUCT == "husky" and VARIANT not in ("other", "noform"):
            # The search form sits on a page reached through the menu, not on the home or shop page.
            if path == "/":
                return self._send(200, '<link href="/wp-content/themes/shop/style.css"><a href="/find/">Find</a>')
            if path == "/find/":
                return self._send(200, '<input type="hidden" class="woof_text_search_nonce" value="%s">' % NONCE)
        if PRODUCT in THEMES:
            theme, old, new = THEMES[PRODUCT]
            if VARIANT == "other":
                theme = "Twenty Twenty"
            if path == "/" and VARIANT != "noplugin":
                return self._send(200, '<link rel="stylesheet" href="/wp-content/plugins/%s-membership/assets/css/'
                                       'membership.min.css?ver=6.7">' % PRODUCT)
            if path == "/":
                return self._send(200, "<p>Hotel</p>")
            if path == "/wp-content/themes/%s/style.css" % PRODUCT:
                version = os.environ.get("LOT2033_VERSION") or (old if VULN else new)
                return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (theme, version), "text/css")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        args = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        if PRODUCT != "husky" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" \
                or args.get("action") != "woof_text_search":
            return self._send(400, "0")
        if args.get("woof_text_search_nonce") != NONCE:
            return self._send(200, "Stop!")
        template = args.get("template", "default")
        if not VULN:
            template = "".join(c for c in template.lower() if c.isalnum() or c in "_-")
        title = '<div class="woof_husky_txt-option-title"><a href="/product/blue-widget/">Blue Widget</a></div>'
        if template in ("default", "../templates/default"):
            option = '<img src="" class="woof_husky_txt-option-thumbnail" alt="" />' + title
        else:
            option = title + '<div class="woof_husky_txt-option-text">&nbsp;%s%s%s.php</div>' % (
                "Forkert sti til skabelon" if VARIANT == "localized" else "Wrong path to template", TEMPLATES, template)
        self._send(200, json.dumps({"options": [option], "pagination": {"pages": 1, "page": 1}}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
