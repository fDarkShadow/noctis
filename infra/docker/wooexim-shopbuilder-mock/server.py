#!/usr/bin/env python3
"""Mock for four WordPress tests: WOOEXIM (CVE-2025-1288), Woomotiv (CVE-2025-13137), Premmerce Customers Manager
(CVE-2025-13369) and ShopBuilder (CVE-2025-13456).

MOCK_CASE: wooexim, woomotiv, premmerce or shopbuilder.
MOCK_MODE: vuln, patched, version (vulnerable version, no reflection), asset (no readme, version on the home page),
libraries (home page carries only bundled library versions), other (another product's readme), catchall (every
page echoes the request).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

CASE = os.environ.get("MOCK_CASE", "wooexim")
MODE = os.environ.get("MOCK_MODE", "patched")
FIXED = MODE == "patched"

SLUG, README, NAME, OLD, NEW, ASSET = {
    "wooexim": ("wooexim", "readme.txt", "WOOEXIM - WooCommerce Export Import Plugin", "5.0", "5.0.1", None),
    "woomotiv": ("woomotiv", "readme.txt", "Live Sales Notification for Woocommerce - Woomotiv", "3.6.3", "3.6.4",
                 "js/front.min.js"),
    "premmerce": ("woo-customers-manager", "readme.txt", "Premmerce WooCommerce Customers Manager", "1.1.14", "1.1.15",
                  None),
    "shopbuilder": ("shopbuilder", "README.txt", "ShopBuilder - WooCommerce Builder For Elementor", "3.2.1", "3.2.2",
                    "assets/js/frontend/frontend.js"),
}[CASE]
VERSION = NEW if FIXED else OLD
BASE = "/wp-content/plugins/" + SLUG + "/"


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

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "<p>%s</p>" % html.escape(self.path))
        if url.path == BASE + README and MODE not in ("asset", "libraries"):
            title = "Another Plugin" if MODE == "other" else NAME
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, VERSION), "text/plain")
        if url.path == "/" and MODE in ("asset", "libraries") and ASSET:
            src = BASE + ASSET + "?ver=" + VERSION
            if MODE == "libraries":
                src = BASE + "assets/vendor/swiper/swiper.min.js?ver=1.0.0"
            return self._send(200, '<script src="%s"></script>' % src)
        if CASE == "shopbuilder" and url.path == "/shop/":
            value = parse_qs(url.query).get("orderby", ["menu_order"])[0]
            if MODE != "vuln":
                value = "menu_order"
            attr = '{"rtsb_order":"ASC","rtsb_orderby":"%s"}' % value
            return self._send(200, "<div data-rtsb-ajax='%s'></div>" % attr.replace('"', "&quot;"))
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        if CASE == "wooexim" and MODE != "catchall" and self.path == BASE + "inc/wooexim-import-result.php":
            if MODE != "vuln":
                return self._send(403, "Forbidden")
            value = form.get("custom_field_name", [""])[0]
            body = "<script>doAjaxImport(0, 0);\n\"custom_field_name\": 's:%d:\"%s\";',\n"
            # The real file dies later on a WordPress function and answers 500.
            return self._send(500, body % (len(value), value))
        if MODE == "catchall":
            return self._send(200, "<p>%s</p>" % html.escape(str(form)))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
