#!/usr/bin/env python3
# WordPress with SMS Alert, Chat Help, Bus Ticket Booking, Subscriptions for PayPal and Cart Weight.
# LOT_MODE: vuln, patched, other (no WordPress), version_only (affected release whose handlers answer as on a fixed
# one), assets_only (no readme.txt), libs_only (no readme.txt, only bundled libraries and other plugins' assets),
# catchall (affected readmes, every POST answers 200 "1").
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
PATCHED = MODE == "patched"

PLUGINS = {
    "sms-alert": ("SMS Alert Order Notifications - WooCommerce", "3.8.8", "3.8.9"),
    "chat-help": ("Chat Help \u2013 Click to Chat Button & Form", "3.1.3", "3.1.4"),
    # The 5.6.8 release of this plugin announces 5.5.7 in its readme.txt.
    "bus-ticket-booking-with-seat-reservation": ("Bus Ticket Booking with Seat Reservation", "5.6.5", "5.5.7"),
    "subscriptions-memberships-for-paypal": ("Subscriptions & Memberships for PayPal", "1.1.7", "1.1.8"),
    "woo-cart-weight": ("Cart Weight for WooCommerce", "1.9.11", "1.9.12"),
}
BUS_CSS = "/wp-content/plugins/bus-ticket-booking-with-seat-reservation/assets/admin/wbtm_admin.css"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "other":
            return self._send(404, "Not found")
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if route.startswith("/chat-help/v1/leads/"):
            if MODE == "vuln":
                return self._send(404, '{"code":"not_found","message":"Leads not found","data":{"status":404}}',
                                  "application/json")
            return self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and '
                              'request method.","data":{"status":404}}', "application/json")
        if path == "/":
            ver = lambda slug: PLUGINS[slug][2 if PATCHED else 1]
            libs = ('<link href="/wp-content/plugins/chat-help/src/assets/css/icofont.min.css?ver=1.0.0">'
                    '<script src="/wp-content/plugins/woocommerce/assets/js/js-cookie/js.cookie.min.js?ver=2.1.4">'
                    '</script>')
            own = ""
            if MODE != "libs_only":
                own = ('<link href="/wp-content/plugins/sms-alert/css/sms_alert_customer_validation_style.css?ver=%s">'
                       '<link href="/wp-content/plugins/chat-help/src/assets/css/chat-help-style.min.css?ver=%s">'
                       % (ver("sms-alert"), ver("chat-help")))
            return self._send(200, "<html><head>" + libs + own + "</head></html>", "text/html")
        if MODE in ("assets_only", "libs_only"):
            return self._send(404, "Not found")
        for slug, (title, old, new) in PLUGINS.items():
            if path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, "=== %s ===\nContributors: lab\nStable tag: %s\n"
                                  % (title, new if PATCHED else old))
        if path == BUS_CSS:
            css = ".wbtm_style { color: #000; }\n"
            if PATCHED:
                css += ".wbtm_price_leg_badge_return { color: #111; }\n"
            return self._send(200, css, "text/css")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "catchall":
            return self._send(200, "1")
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if form.get("action") != ["process_campaign"]:
            return self._send(400, "0")
        if MODE == "vuln" and form.get("order_statuses") and form.get("searchdata"):
            return self._send(200, "3")
        self._send(200, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
