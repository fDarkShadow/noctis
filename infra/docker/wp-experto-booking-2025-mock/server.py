#!/usr/bin/env python3
# One WordPress plugin per container (WPEB_PRODUCT), vulnerable or fixed (WPEB_MODE).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPEB_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPEB_PRODUCT", "experto-cta-widget")
# VARIANT: "" (the plugin), "noreadme" (readme not served), "other" (a site that answers every
# request the same way, "icons loaded" or an empty body according to WPEB_ECHO), "nohook"
# (the readme announces the affected release but the actions are refused).
VARIANT = os.environ.get("WPEB_VARIANT", "")
ECHO = os.environ.get("WPEB_ECHO", "")
PLUGINS = {
    "experto-cta-widget": ("1.1.1", "1.2.1", "Experto CTA Widget - Call To Action, Sticky CTA", "README.txt"),
    "booking-and-rental-manager-for-woocommerce": ("2.3.8", "2.3.9", "Booking and Rental Manager", "readme.txt"),
    "wc-pickup-store": ("1.8.9", "1.8.10", "WC Pickup Store", "readme.txt"),
    "custom-css-editor": ("1.4.0", "1.4.1", "Custom CSS", "readme.txt"),
}
BOOKING_ACTIONS = {"rbfw_faq_data_save", "rbfw_faq_delete_item"}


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
        vuln_version, fixed_version, title, readme = PLUGINS[PRODUCT]
        version = os.environ.get("WPEB_VERSION") or (vuln_version if VULN else fixed_version)
        if VARIANT == "other":
            self._send(200, ECHO)
        elif url.path == f"/wp-content/plugins/{PRODUCT}/{readme}" and VARIANT != "noreadme":
            extra = "Contributors: FRESHFACE\nStable tag: 4.6.1\n" if PRODUCT == "custom-css-editor" else f"Stable tag: {version}\n"
            self._send(200, f"=== {title} ===\n{extra}\n== Changelog ==\n\n= {version} =\n* Release\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        action = parse_qs(body).get("action", [""])[0]
        if VARIANT == "other":
            self._send(200, ECHO)
        elif url.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif VULN and VARIANT != "nohook" and PRODUCT == "experto-cta-widget" and action == "esc_admin_side_action":
            self._send(200, "icons loaded")
        elif VULN and VARIANT != "nohook" and PRODUCT == "booking-and-rental-manager-for-woocommerce" and action in BOOKING_ACTIONS:
            self._send(200, "")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
