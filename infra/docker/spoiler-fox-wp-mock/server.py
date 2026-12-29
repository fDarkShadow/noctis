#!/usr/bin/env python3
"""WordPress mock for the Social Auto Poster, PDF Vouchers, FOX, Affiliate Super Assistent and Simple Spoiler
feeds (MOCK_PRODUCT).

MOCK_MODE: vuln | patched | other (WordPress without the plugin) | catchall (echoes every request)
           | asset (affected, no readme) | libs (only bundled libraries) | old (release before the affected range)
           | blocked (FOX: AJAX refused) | backport (FOX: fixed code, old readme) | inactive (FOX: plugin disabled).
           | oldtitle (ASA: affected release with the former readme title) | corever (affected release, but the
             asset carries the WordPress version) | redirect (FOX: AJAX answers 301).
MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "fox")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product: (slug, readme title, affected version, fixed version, public asset)
PRODUCTS = {
    "social": ("social-auto-poster", "Social Auto Poster", "5.3.14", "5.3.15", "includes/css/style-public.css"),
    "vouchers": ("woocommerce-pdf-vouchers", "WooCommerce - PDF Vouchers", "4.9.3", "4.9.4",
                 "includes/js/woo-vou-public.js"),
    "fox": ("woocommerce-currency-switcher", "FOX - Currency Switcher Professional for WooCommerce", "1.4.2", "1.4.8",
            "js/front.js"),
    "asa": ("amazonsimpleadmin", "Affiliate Super Assistent", "1.5.3", "1.5.4", "css/asa.css"),
    "spoiler": ("simple-spoiler", "Simple Spoiler", "1.3", "1.4", "js/simple-spoiler.min.js"),
}
CAPTION = re.compile(r"\]\[caption width=\d+ caption=(\w+)\]")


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

    def _route(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace")) if length else {}
        slug, title, old, new, asset = PRODUCTS[PRODUCT]
        if MODE == "catchall":
            echo = html.escape(unquote(self.path) + str(form))
            return self._send(200, f"<html>{title} woocs_amount_custom_price wp-caption-text Stable tag: {old} {echo}</html>")
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        installed = MODE != "other"
        version = {"patched": new, "old": "1.1", "corever": "3.7.1", "oldtitle": "1.4.15"}.get(MODE, old)
        if MODE == "oldtitle":
            title = "AmazonSimpleAdmin"

        if path == f"/wp-content/plugins/{slug}/readme.txt" and installed and MODE not in ("asset", "libs", "corever"):
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")

        if path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            if MODE == "redirect":
                self.send_response(301)
                self.send_header("Location", "/")
                self.send_header("Content-Length", "0")
                return self.end_headers()
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            if (PRODUCT == "fox" and installed and MODE != "inactive"
                    and form.get("action", [""])[0] == "woocs_get_custom_price_html"):
                value = form.get("custom_prices[0][value]", [""])[0]
                price = '<span class="woocs_amount_custom_price">1.00</span>'
                m = CAPTION.search(value)
                if MODE == "vuln" and m:
                    price += f'<figure class="wp-caption alignnone">x<figcaption class="wp-caption-text">{m.group(1)}</figcaption></figure>'
                escaped = price.replace('"', '\\"').replace("/", "\\/")
                return self._send(200, f'{{"1":"{escaped}"}}', "application/json")
            return self._send(400, "0")

        if path == "/":
            tags = ('<script src="/wp-includes/js/%s?ver=3.7.1"></script>'
                    % ("wp-embed.min.js" if MODE == "corever" else "jquery/jquery.min.js"))
            if installed:
                base = f"{PREFIX}/wp-content/plugins/{slug}"
                tags += f'<script src="{base}/includes/js/select2.min.js?ver=4.0.13"></script>'
                if MODE != "libs":
                    tags += f'<link href="{base}/{asset}?ver={version}" />'
            return self._send(200, f"<html><head>{tags}</head><body>A WordPress site</body></html>")
        return self._send(404, "Not found")

    do_GET = do_POST = _route


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
