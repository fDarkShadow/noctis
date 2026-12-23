#!/usr/bin/env python3
"""WooCommerce shop with Funnel Builder: cart, classic checkout nonce and order-review refresh.

FUNNEL_MODE=vuln (3.15.0.2) runs any controller method named in wfacp_input_hidden_data; patched
(3.15.0.3) only runs the cart actions. FUNNEL_CHECKOUT=block serves a checkout without the nonce.
"""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("FUNNEL_MODE", "patched") == "vuln"
BLOCK = os.environ.get("FUNNEL_CHECKOUT") == "block"
VERSION = os.environ.get("FUNNEL_VERSION") or ("3.15.0.2" if VULN else "3.15.0.3")
SESSION = "wp_woocommerce_session_4f77b8851225b8b849086327b2754381"
NONCE = "6c1e5f1052"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/funnel-builder/readme.txt":
            self._send(200, f"=== Funnel Builder for WooCommerce Checkout by FunnelKit ===\nStable tag: {VERSION}\n", "text/plain")
        elif query.get("rest_route") == ["/wc/store/v1/products"]:
            self._send(200, '[{"id":10,"name":"P1","type":"simple"}]', "application/json")
        elif url.path == "/checkout/":
            if SESSION + "=t_mock" not in self.headers.get("Cookie", ""):
                self._send(302, "", headers=[("Location", "/cart/")])
            elif BLOCK:
                self._send(200, '<div class="wp-block-woocommerce-checkout"></div>')
            else:
                self._send(200, "<script>var wc_checkout_params = {" + f'"update_order_review_nonce":"{NONCE}"' + "};</script>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        query = parse_qs(urlsplit(self.path).query)
        form = parse_qs(self._body())
        action = query.get("wc-ajax", [""])[0]
        if action == "add_to_cart" and form.get("product_id") == ["10"]:
            self._send(200, '{"fragments":{}}', "application/json", [
                ("Set-Cookie", "woocommerce_items_in_cart=1; path=/"),
                ("Set-Cookie", "woocommerce_cart_hash=25203e69; path=/"),
                ("Set-Cookie", SESSION + "=t_mock%7C1798190622; path=/; HttpOnly"),
            ])
            return
        if action != "update_order_review" or form.get("security") != [NONCE] or SESSION + "=t_mock" not in self.headers.get("Cookie", ""):
            self._send(403, "-1", "text/plain")
            return
        post = parse_qs(form.get("post_data", [""])[0])
        data = json.loads(post.get("wfacp_input_hidden_data", ["{}"])[0])
        result = {"action": data.get("action"), "wfacp_id": 0, "callback_id": ""}
        if VULN and data.get("action") == "get_available_public_endpoints":
            result.update({"wfacp_get_divi_form_data": "get_divi_form_data", "wfacp_analytics": "analytics"})
        self._send(200, json.dumps({"result": "success", "fragments": {"wfacp_ajax_data": result}}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
