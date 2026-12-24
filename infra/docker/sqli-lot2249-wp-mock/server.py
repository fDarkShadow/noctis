#!/usr/bin/env python3
"""WordPress SQL injection mocks: WP_PRODUCT picks the plugin, WP_MODE vuln|patched, WP_VARIANT a special case."""
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve   # provided by noctis/py-mock-base

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")

# product -> (slug, readme title, vulnerable version, fixed version)
PLUGINS = {
    "facturante": ("facturante", "Facturante - Facturación Electrónica", "1.0.10", "1.13"),
    "fable": ("fable-extra", "Fable Extra", "1.0.6", "1.0.7"),
    "easyguide": ("wp-easy-guide", "WordPress Easy Guide", "1.0", "1.0.1"),
    "giftcard": ("woocommerce-ultimate-gift-card", "WooCommerce Ultimate Gift Card", "2.9.6", "2.9.7"),
    "school": ("school-management", "School Management", "92.0.0", "93.0.0"),
}
SLUG, TITLE, OLD, NEW = PLUGINS.get(PRODUCT, ("none", "none", "0", "0"))
VERSION = OLD if VULN else NEW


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

    def _home(self):
        base = f"/wp-content/plugins/{SLUG}/assets"
        if VARIANT == "assets":
            names = [f"{base}/css/public.css?ver={VERSION}", f"{base}/js/public.js?ver={VERSION}"]
        elif VARIANT == "libs":
            names = [f"{base}/js/select2.min.js?ver=2.0.1", f"{base}/js/swiper.min.js?ver=2.0.1",
                     f"{base}/vendor/x/app.js?ver=21.0.1", f"{base}/vendor/x/app.css?ver=21.0.1"]
        else:
            names = []
        links = "".join(f"<script src='{n}'></script>" for n in names)
        return self._send(200, f"<html><head><meta name=\"generator\" content=\"WordPress 6.8.1\" />{links}</head></html>")

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if PRODUCT not in PLUGINS or VARIANT == "other":
            return self._send(404, "Not found")
        if path == f"/wp-content/plugins/{SLUG}/readme.txt" and VARIANT not in ("assets", "libs"):
            return self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Description ==\n", "text/plain")
        if PRODUCT == "fable" and urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("rest_route") == ["/wc/store/v1/products"]:
            return self._send(200, '[{"id":15,"name":"Blue mug"}]', "application/json")
        if path == "/":
            return self._home()
        return self._send(404, "Not found")

    def do_POST(self):
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = urllib.parse.parse_qs(body)
        if VARIANT == "other":
            return self._send(404, "Not found")
        if VARIANT == "echo":
            return self._send(200, body)
        if PRODUCT == "facturante" and query.get("wc-api") == ["woo_facturante"]:
            m = re.search(r"<IdComprobante>NULL UNION SELECT CONCAT\(0x6e637473,(\d+)\*(\d+)\)</IdComprobante>", body)
            if VULN and m:
                return self._send(200, f"Se actualizo el estado de la orden ncts{int(m[1]) * int(m[2])}")
            c = re.search(r"<IdComprobante>NULL UNION SELECT 1 FROM DUAL WHERE (\d+)=(\d+)</IdComprobante></a>", body)
            if VULN and c and c[1] == c[2]:
                return self._send(500, "<p>There has been a critical error on this website.</p>")
            return self._send(200, "Error al tratar de encontrar la orden")
        if PRODUCT == "fable" and url.path == "/wp-admin/admin-ajax.php" and form.get("action") == ["fable_extra_search_product"]:
            item = "<li><div class=\"fable_extra_result_link\"><span class=\"product-title\">Blue mug</span></div></li>"
            if VARIANT == "catchall":
                return self._send(200, item)
            if not VULN:
                return self._send(403, "-1")
            m = re.fullmatch(r"-1 OR \((\d+)=(\d+) AND p\.ID=15\)", form.get("category", [""])[0])
            return self._send(200, item if m and m[1] == m[2] else "")
        if PRODUCT == "easyguide" and query.get("rest_route") == ["/wpeg/v1/reorder_step"]:
            m = re.search(r"SLEEP\((\d+)\)", form.get("to_id", [""])[0])
            if VARIANT == "slow":
                time.sleep(4)
            elif VULN and m:
                time.sleep(min(int(m[1]), 5))
            return self._send(200, '{"status":200}', "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
