#!/usr/bin/env python3
"""WordPress plugin mock: Timetics, Cool Author Box, E-cab Taxi, Terms & Conditions Per Product and WpEvently.

PRODUCT  plugin slug served
MODE     vuln | patched | other (no such plugin) | catchall (every admin-ajax call gets the proof answer)
PREFIX   directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "")
MODE = os.environ.get("MODE", "patched")
PREFIX = os.environ.get("PREFIX", "")

# slug: (readme header, vulnerable version, fixed version, version source, ajax (method, action, vuln, patched))
PRODUCTS = {
    'timetics': ('===Appointment Booking Calendar - WP Timetics Booking Plugin ===', '1.0.29', '1.0.30', 'stable', None),
    'hm-cool-author-box-widget': ('===  Cool Author Box - For Widget and Post Content ===', '2.9.9', '3.0.0', 'stable', ('GET', 'hmcabw_get_image', '{"success":true,"data":{"image":""}}', '{"success":false}')),
    'ecab-taxi-booking-manager': ('=== Taxi Booking Manager for WooCommerce - WordPress plugin | Ecab ===', '1.2.1', '1.2.2', 'stable', ('POST', 'mptbm_disable_field', 'failed', '0')),
    'terms-and-conditions-per-product': ('=== Terms & Conditions Per Product ===', '1.2.15', '1.2.16', 'stable', None),
    'mage-eventpress': ('=== Event Manager and Tickets Selling Plugin for WooCommerce - WpEvently - WordPress Plugin ===', '4.2.8', '4.3.0', 'changelog', None),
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

    def _ajax(self, method, action):
        ajax = PRODUCTS[PRODUCT][4]
        if ajax and MODE == "catchall":
            return self._send(200, ajax[2])
        if not ajax or MODE == "other" or method != ajax[0] or action != ajax[1]:
            return self._send(400, "0")
        return self._send(200, ajax[2] if MODE == "vuln" else ajax[3])

    def do_GET(self):
        url = urlsplit(self.path)
        header, vuln, fixed, source, _ = PRODUCTS[PRODUCT]
        if url.path == PREFIX + "/wp-admin/admin-ajax.php":
            return self._ajax("GET", parse_qs(url.query).get("action", [""])[0])
        if url.path == PREFIX + "/wp-content/plugins/%s/readme.txt" % PRODUCT and MODE != "other":
            version = vuln if MODE == "vuln" else fixed
            tag = "trunk" if source == "changelog" else version
            return self._send(200, "%s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (header, tag, version), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if urlsplit(self.path).path == PREFIX + "/wp-admin/admin-ajax.php":
            return self._ajax("POST", parse_qs(body).get("action", [""])[0])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
