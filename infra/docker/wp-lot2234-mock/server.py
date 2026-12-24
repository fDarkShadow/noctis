#!/usr/bin/env python3
# Mock of four WordPress plugins (SQL injection tests).
# LOT_PRODUCT: localseo | ggbt | novaposhta | ltl.
# LOT_MODE: vuln (old readme and injectable), version (old readme, injection not answered),
# patched (release above the range), stale (fixed release whose readme lags, LTL only), oldtitle (older readme title), other (another product under the same paths).
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "")
MODE = os.environ.get("LOT_MODE", "patched")
COMPUTED = "noctis%d" % (7331 * 3)
EXPR = "CONCAT(0x6e6f63746973,7331*3)"

# slug, readme name, title, vulnerable version, version above the range
PLUGINS = {
    "localseo": ("dh-local-seo", "readme.txt", "Wordpress Local SEO", "2.3", "2.4"),
    "ggbt": ("gg-bought-together", "readme.txt", "GG Bought Together for WooCommerce", "1.0.1", "1.0.3"),
    "novaposhta": ("nova-poshta-ttn", "README.txt", "Shipping for Nova Poshta", "1.19.6", "1.19.7"),
    "ltl": ("ltl-freight-quotes-worldwide-express-edition", "readme.txt",
            "LTL Freight Quotes - Worldwide Express Edition", "5.0.20", "5.0.21"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, value):
        self._send(200, json.dumps(value, separators=(",", ":")), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query).items()}
        if PRODUCT in PLUGINS:
            slug, readme, title, old, new = PLUGINS[PRODUCT]
            if url.path == "/wp-content/plugins/%s/%s" % (slug, readme):
                if MODE == "oldtitle":
                    title = {"localseo": "WP Local SEO", "novaposhta": "Nova Poshta TTN"}[PRODUCT]
                if MODE == "other":
                    title = "Another Plugin"
                # the fixed LTL package still announces the previous release
                version = new if MODE == "patched" else old
                return self._send(200, "\ufeff=== %s ===\nStable tag: %s\n" % (title, version))
        if (PRODUCT == "ltl" and MODE == "stale" and url.path
                == "/wp-content/plugins/ltl-freight-quotes-worldwide-express-edition/Carrier_Logos/taxa.png"):
            return self._send(200, "PNG", "image/png")
        if (PRODUCT == "localseo" and url.path == "/wp-admin/admin-ajax.php"
                and params.get("action") == "wpl_get_location_list"):
            if MODE == "vuln" and "UNION SELECT 0," + EXPR in params.get("exclude", ""):
                return self._json([{"label": COMPUTED, "name": False, "location_id": "0"}])
            return self._send(200, "null", "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if (PRODUCT == "novaposhta" and MODE == "vuln"
                and parse_qs(url.query).get("rest_route") == ["/mrk/v1/get_city_warehouses"]
                and "UNION SELECT " + EXPR in form.get("id", "")):
            # the route returns a JSON string that the REST server encodes a second time
            return self._json(json.dumps([{"description": COMPUTED}], separators=(",", ":")))
        if (PRODUCT == "ltl" and url.path == "/wp-admin/admin-ajax.php"
                and form.get("action") == "en_wwe_ltl_edit_shipping_rule"):
            if MODE == "vuln" and "UNION SELECT 1," + EXPR in form.get("edit_id", ""):
                return self._json({"rule_data": {"id": "1", "name": COMPUTED}, "product_tags_markup": ""})
            return self._json({"rule_data": False, "product_tags_markup": ""})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
