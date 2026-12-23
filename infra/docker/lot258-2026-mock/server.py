#!/usr/bin/env python3
"""WordPress with Immersive Shopping and Videos, Listdom, WPML Multicurrency, Tilopay and NextMove Lite."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT258_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT258_OTHER") == "1"  # a site without any of these plugins
NOREADME = os.environ.get("LOT258_NOREADME") == "1"  # plugin readme files not served
NOPROBE = os.environ.get("LOT258_NOPROBE") == "1"  # request parameters filtered in front of the site
CATCHALL = os.environ.get("LOT258_CATCHALL") == "1"  # answers every request with the same redirect
RATELIMIT = os.environ.get("LOT258_RATELIMIT") == "1"  # the request for an unknown order is dropped

READMES = {
    "immersive-shopping-and-videos": ("=== Immersive Shopping and Videos ===", "1.16", "1.14"),
    "listdom": ("=== Listdom: AI-powered Business Directory with Classifieds Ads Listings ===", "6.4.0", "6.5.0"),
    "woocommerce-multilingual": ("=== WPML Multilingual & Multicurrency for WooCommerce ===", "5.6.3", "5.9.2"),
    "tilopay": ("=== Tilopay ===", "3.1.3", "3.1.4"),
    "woo-thank-you-page-nextmove-lite": ("=== NextMove Lite - Thank You Page for WooCommerce ===", "2.24.0", "2.25.0"),
}
PAGE = "<!DOCTYPE html><html><head><title>Site</title></head><body><p>Welcome to our site.</p></body></html>"
ORDER_ID = 14
ORDER_KEY = "wc_order_NoctisMockKey1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if CATCHALL:
            oid = q.get("order-received", "1")
            return self._send(302, "", location=f"/?key={ORDER_KEY}&order_id={oid}")
        m = re.fullmatch(r"/wp-content/plugins/([^/]+)/readme\.txt", url.path)
        if m:
            if m[1] in READMES and not OTHER and not NOREADME:
                name, old, new = READMES[m[1]]
                return self._send(200, f"{name}\nStable tag: {old if VULN else new}\n", "text/plain")
            return self._send(404, "Not found")
        if url.path != "/":
            return self._send(404, "Not found")
        if "rest_route" in q:
            return self._send(200, '[{"id":9}]' if q["rest_route"] == "/wp/v2/pages" else '[{"id":1}]',
                              "application/json")
        if not OTHER and not NOPROBE:
            if "message_error" in q and VULN:
                return self._send(200, '<div class="wc-block-components-notice-banner is-error" role="alert">Error: '
                                  + re.sub(r"[<>\"']", "", q["message_error"]) + "</div>\n" + PAGE)
            if q.get("klarna_order") and q.get("key"):
                oid = q.get("order-received", "")
                if RATELIMIT and oid == "999999999":
                    self.close_connection = True
                    return
                if oid == str(ORDER_ID) and (VULN or q["key"] == ORDER_KEY):
                    return self._send(302, "", location=f"/?xlwcty_thankyou=ty&key={ORDER_KEY}&order_id={oid}")
                return self._send(404, PAGE)
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
