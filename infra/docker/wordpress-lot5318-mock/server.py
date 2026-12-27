#!/usr/bin/env python3
# Mock for the WordPress tests CVE-2024-0626 (Clover), -0629 (2Checkout), -0631 (Duitku), -0680 (WP Private Content
# Plus) and -0681 (Page Restriction).
# MOCK_PRODUCT: clover, twocheckout, duitku, ppcp or papr. MOCK_MODE: vuln, patched, inactive (readme of an affected
# release, plugin not loaded), blocked (callback filtered), public (affected release, nothing restricted) or other (a
# catch-all application answering every path with an empty 200).
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "clover")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product: (slug, readme title, affected version, fixed version)
PLUGINS = {
    "clover": ("woo-clover-gateway-by-zaytech", "WooCommerce Clover Payment Gateway", "1.3.1", "1.3.2"),
    "twocheckout": ("woocommerce-2checkout-payment", "2Checkout Payment Gateway for WooCommerce", "6.2", "6.3"),
    "duitku": ("duitku-social-payment-gateway", "Duitku Payment Gateway", "2.11.6", "2.11.7"),
    "ppcp": ("wp-private-content-plus", "WP Private Content Plus", "3.6", "3.6.2"),
    "papr": ("page-and-post-restriction", "Page Restriction WordPress (WP) - Protect WP Pages/Post", "1.3.4", "1.7.1"),
}
CALLBACKS = {"clover": "woocci_zaytech", "twocheckout": "wc_gateway_nm_twocheckout"}


def readme():
    _, title, affected, fixed = PLUGINS[PRODUCT]
    version = fixed if MODE == "patched" else affected
    if PRODUCT == "duitku":  # the real readme keeps "Stable tag: 2.11"; the changelog gives the patch level
        return f"=== {title} ===\r\nStable tag: 2.11\r\n\r\n== Changelog ==\r\n\r\n= {version} February 26, 2024 =\r\n"
    return f"=== {title} ===\r\nStable tag: {version}\r\n\r\n== Changelog ==\r\n= {version} =\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _page(self, path, content):
        link = f"http://{self.headers.get('Host', 'localhost')}{PREFIX}{path}"
        return {"link": link, "content": {"rendered": content, "protected": False}}

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if MODE == "other":
            return self._send(200)
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{PLUGINS[PRODUCT][0]}/readme.txt":
            return self._send(200, readme(), "text/plain")
        if "wc-api" in query:
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            # 2Checkout has no fixed release, so its "patched" 6.3 stand-in still registers the callback.
            registered = MODE == "vuln" or (MODE == "patched" and PRODUCT == "twocheckout")
            if registered and query["wc-api"] == CALLBACKS.get(PRODUCT):
                return self._send(200)
            return self._send(400, "-1")
        if "rest_route" in query:
            items = []
            if query["rest_route"] == "/wp/v2/pages":
                # A shop page that redirects elsewhere than the home page, whatever the mode.
                items.append(self._page("/?page_id=7", "<div>Checkout form</div>"))
                if MODE != "public":
                    items.append(self._page("/?page_id=10", "<p>Members only text \U0001F389\f</p>"))
            return self._send(200, json.dumps(items).replace("/", "\\/"), "application/json")
        if query.get("page_id") == "7":
            return self._send(302, headers={"Location": f"{PREFIX}/?page_id=6"})
        if query.get("page_id") == "10" and PRODUCT == "ppcp":
            return self._send(302, headers={"Location": f"http://{self.headers.get('Host', '')}{PREFIX}"})
        if query.get("page_id") == "10" and PRODUCT == "papr":
            return self._send(500, '<body id="error-page"><div class="wp-die-message">Oops! You are not authorized to '
                                   'access this</div></body>')
        if path in ("/", ""):
            return self._send(200, "<html><title>Shop</title></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
