#!/usr/bin/env python3
"""WordPress mock for CVE-2025-1440, -14442, -14460, -14461 and -14463 (five plugins).

LOT_MODE: vuln | patched | inactive (plugin files present, plugins not loaded) |
emptyexport (vulnerable, export file holds the header only) | stalereadme (fixed Piraeus
release whose "Stable tag" lags behind the changelog) | patchedinplace (old readme,
fixed Piraeus and Xendit handlers) | absent (no such plugin) |
catchall (every path returns the same export with rows).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
VULN = MODE in ("vuln", "inactive", "emptyexport")
OLD_README = VULN or MODE == "patchedinplace"
ACTIVE = MODE in ("vuln", "patched", "emptyexport", "stalereadme", "patchedinplace")

# slug: (readme name, title, vulnerable version, fixed version)
PLUGINS = {
    "advanced-iframe": ("readme.txt", "Advanced iFrame", "2024.5", "2025.2"),
    "secure-copy-content-protection": (
        "README.txt", "Secure Copy Content Protection and Content Locking", "4.9.2", "4.9.3"),
    "woo-payment-gateway-for-piraeus-bank": (
        "README.txt", "Piraeus Bank WooCommerce Payment Gateway", "3.1.4", "3.2.0"),
    "woo-xendit-virtual-accounts": ("readme.txt", "Xendit Payment", "6.0.2", "6.1.0"),
    "wp-paypal": ("readme.txt", "Payment Button for PayPal", "1.2.3.41", "1.2.3.42"),
}

HEADER = '\ufeff"Shortcode ID","User Email","User Name","User IP",Date,"WP User","User Roles","City, Country"\n'
ROW = '1,user@example.invalid,"Mock User",192.0.2.9,"2027-01-01 10:00:00",,Guest,"Paris, France"\n'
EXPORT = ("/wp-content/plugins/secure-copy-content-protection/admin/partials/results/"
          "exported_sccp/exported_sccp.csv")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self, path):
        for slug, (name, title, old, new) in PLUGINS.items():
            if path == "/wp-content/plugins/%s/%s" % (slug, name):
                version = old if OLD_README else new
                stable = version
                if MODE == "stalereadme" and slug == "woo-payment-gateway-for-piraeus-bank":
                    stable = "1.7.1"
                return ("=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\nNotes\n"
                        % (title, stable, version))
        return None

    def _wc_api(self, query):
        api = query.get("wc-api", [""])[0].lower()
        if api == "wc_piraeusbank_gateway" and ACTIVE:
            if query.get("peiraeus") == ["fail"] and MODE in ("vuln", "emptyexport"):
                # loading an order that does not exist throws before anything is saved
                self._send(500, "<p>There has been a critical error on this website.</p>")
            else:
                self._send(302, "", headers=[("Location", "/checkout/")])
        elif api == "wc_xendit_callback" and ACTIVE:
            if VULN:
                self._send(200, "-1")
            else:
                self._send(401, "Invalid signature")
        else:
            self._send(400, "-1")

    def _ajax(self, action):
        if ACTIVE and VULN and action == "wppaypalcheckout_ajax_process_order":
            self._send(200, "")
        else:
            self._send(400, "0")

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            self._send(200, HEADER + ROW, "text/csv; charset=UTF-8")
            return
        if "wc-api" in query:
            self._wc_api(query)
            return
        if url.path == "/wp-admin/admin-ajax.php":
            self._ajax(form.get("action", [""])[0])
            return
        if MODE != "absent":
            readme = self._readme(url.path)
            if readme is not None:
                self._send(200, readme, "text/plain; charset=UTF-8")
                return
            if url.path == EXPORT and VULN:
                body = HEADER if MODE == "emptyexport" else HEADER + ROW
                self._send(200, body, "text/csv; charset=UTF-8")
                return
        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode(errors="replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
