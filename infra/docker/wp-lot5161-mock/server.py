#!/usr/bin/env python3
"""Lot 5161 WordPress shortcode mock.

LOT5161_PRODUCT: stock | orders | album | sbcf
LOT5161_MODE: vuln | blind (affected release, probe not possible) | patched | other (catch-all echo)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT5161_PRODUCT", "stock")
MODE = os.environ.get("LOT5161_MODE", "patched")
NONCE = "0a1b2c3d4e"
RELEASES = {
    "stock": ("back-in-stock-notifier-for-woocommerce",
              "Back In Stock Notifier for WooCommerce | WooCommerce Waitlist Pro", "5.3.1", "5.3.2"),
    "orders": ("woo-orders-tracking", "Orders Tracking for WooCommerce", "1.2.9", "1.2.11"),
    "album": ("album-and-image-gallery-plus-lightbox", "Album and Image Gallery plus Lightbox", "2.0", "2.1"),
    "sbcf": ("simple-basic-contact-form", "Simple Basic Contact Form", "20240502", "20240511"),
}
SLUG, TITLE, OLD, NEW = RELEASES[PRODUCT]
CAPTION = r"\[caption width=99 caption=(noctis[0-9a-f]+)\]x\[/caption\]"


def wp_json(value):
    return json.dumps(value, separators=(",", ":")).replace("/", "\\/")


def render(value, closing):
    """A vulnerable release runs the caption shortcode placed after `closing`."""
    m = re.search(re.escape(closing) + CAPTION, value)
    if MODE == "vuln" and m:
        return ('<figure style="width: 99px" class="wp-caption alignnone">x'
                '<figcaption class="wp-caption-text">%s</figcaption></figure>' % m.group(1))
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _base(self):
        return "http://%s" % self.headers.get("Host", "localhost")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "other":
            self._send(200, "<html><body>%s</body></html>" % unquote_plus(self.path))
        elif url.path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            version = NEW if MODE == "patched" else OLD
            self._send(200, "=== %s ===\nStable tag: %s\n\n== Description ==\n" % (TITLE, version), "text/plain")
        elif route == "/wc/store/v1/products" and PRODUCT == "stock" and MODE != "blind":
            self._send(200, wp_json([{"permalink": self._base() + "/product/widget/"}]), "application/json")
        elif url.path == "/product/widget/" and PRODUCT == "stock":
            self._send(200, '<input type="submit" data-security="%s"\n data-variation_id=""\n'
                            ' data-product_id="11"\n class="cwg_popup_submit " value="Subscribe Now" />' % NONCE)
        elif route == "/wp/v2/pages" and PRODUCT in ("orders", "album"):
            self._send(200, wp_json(self._pages()), "application/json")
        elif PRODUCT == "orders" and query.get("pagename") == ["orders-tracking"] and "tracking_id" not in query:
            if MODE == "blind":
                self._send(404, "Not found")
            else:
                self._send(200, '<form class="vi-woo-orders-tracking-form-search"><input type="hidden" '
                                'id="woo_orders_tracking_nonce" name="woo_orders_tracking_nonce" value="%s" /></form>'
                                % NONCE)
        elif PRODUCT == "orders" and query.get("pagename") == ["orders-tracking"]:
            value = query.get("tracking_id", [""])[0]
            nonce = query.get("woo_orders_tracking_nonce", [""])[0]
            shown = render(value, "']") if nonce == NONCE else ""
            self._send(200, "<div>%s</div>" % (shown or "Please enter your tracking number."))
        elif url.path == "/albums/" and PRODUCT == "album":
            value = query.get("album", [""])[0]
            shown = render(value, "]") if query.get("album_ses") == ["1"] else ""
            self._send(200, "<div class='aigpl-breadcrumb-wrp'>Main Album</div>%s" % shown)
        else:
            self._send(404, "Not found")

    def _pages(self):
        if MODE == "blind":
            return [{"link": self._base() + "/sample-page/", "content": {"rendered": "<p>Hello</p>"}}]
        if PRODUCT == "orders":
            # the plugin's own tracking page is empty in the API: the form is added at display time
            return [{"link": self._base() + "/orders-tracking/", "content": {"rendered": ""}}]
        content = ('<div class="aigpl-gallery-album-wrp aigpl-gallery-album"><a href="%s/albums/?album=13'
                   '&#038;album_ses=1#aigpl-album-gallery-1">Album one</a></div>' % self._base())
        return [{"link": self._base() + "/albums/", "content": {"rendered": content}}]

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if MODE == "other":
            self._send(200, "<html><body>%s</body></html>" % form)
        elif (urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and PRODUCT == "stock"
              and form.get("action") == ["cwg_trigger_popup_ajax"] and form.get("security") == [NONCE]):
            shown = render(form.get("product_id", [""])[0], "']")
            self._send(200, shown + "<form class='cwginstock-subscribe-form'></form>")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
