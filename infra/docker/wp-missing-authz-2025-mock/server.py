#!/usr/bin/env python3
# One WordPress plugin per container (WPMA_PRODUCT), vulnerable or fixed (WPMA_MODE).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPMA_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPMA_PRODUCT", "emi-calculator")
# VARIANT: "" (the plugin), "noreadme" (version only on the home page asset), "other" (a site without
# the plugin that answers every request the same way), "sibling" (LTL only: the small package edition).
VARIANT = os.environ.get("WPMA_VARIANT", "")
PLUGINS = {'emi-calculator': ('1.1', '1.2', 'EMI Calculator'), 'pallet-packaging-for-woocommerce': ('1.1.15', '1.1.16', 'Pallet Packaging for WooCommerce'), 'ltl-freight-quotes-unishippers-edition': ('2.5.8', '2.5.9', 'LTL Freight Quotes - Unishippers Edition'), 'awesome-event-booking': ('2.7.2', '2.7.5', 'Awesome Event Booking'), 'vikbooking': ('1.7.2', '1.7.3', 'VikBooking Hotel Booking Engine & PMS')}
ASSETS = {
    "awesome-event-booking": "awesome-event-booking/src/js/select2.min.js",
    "vikbooking": "vikbooking/site/resources/vikbooking_styles.css",
}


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

    def do_GET(self):
        url = urlsplit(self.path)
        vuln_version, fixed_version, title = PLUGINS[PRODUCT]
        version = vuln_version if VULN else fixed_version
        if VARIANT == "other":
            self._send(200, "[]")
        elif url.path == f"/wp-content/plugins/{PRODUCT}/readme.txt" and VARIANT == "":
            stable = "trunk" if PRODUCT == "awesome-event-booking" else version
            self._send(200, f"\ufeff=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {version} =\n* Release\n", "text/plain")
        elif url.path == "/" and "rest_route" not in url.query and PRODUCT in ASSETS:
            self._send(200, f"<html><head><script src='/wp-content/plugins/{ASSETS[PRODUCT]}?ver={version}'></script></head></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if VARIANT == "other":
            self._send(200, "[]")
        elif PRODUCT == "pallet-packaging-for-woocommerce" and url.path == "/wp-admin/admin-ajax.php":
            if parse_qs(body).get("action") != ["en_suspend_automatic_detection_pallet"]:
                self._send(400, "0")
            elif VULN:
                self._send(200, "[]")
            else:
                self._send(200, '{"error":true,"message":"Unauthorized Access."}')
        elif PRODUCT == "ltl-freight-quotes-unishippers-edition" and parse_qs(url.query).get("rest_route") == ["/fdo-coupon-update/v1"]:
            if VARIANT == "sibling":
                self._send(200, '{"install_carriers":["UNI_PL","Unishiper"]}', "application/json")
            elif VULN:
                self._send(200, '{"install_carriers":["Unishiper"]}', "application/json")
            else:
                self._send(401, '{"code":"rest_authentication_error","message":"Invalid Authorization header format.","data":{"status":401}}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
