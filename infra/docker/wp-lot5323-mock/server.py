#!/usr/bin/env python3
"""WordPress mock for lot 5323: Hustle, InfiniteWP Client, Hash Elements, Product Table, Popup Box.

PRODUCT selects the plugin (or "other" / "catchall"). WP_MODE is vuln or patched. STATE=inactive serves
the readme of a deactivated plugin (no AJAX action); STATE=blocked refuses admin-ajax.php, PHP files
and table pages; STATE=restricted refuses the REST API, the product table being on /shop/.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "other")
VULN = os.environ.get("WP_MODE", "patched") == "vuln"
STATE = os.environ.get("STATE", "active")

PLUGINS = {
    "hustle": ("wordpress-popup", "Hustle - Email Marketing, Lead Generation, Optins, Popups", "7.8.5", "7.8.6"),
    "iwp": ("iwp-client", "InfiniteWP Client", "1.13.0", "1.13.1"),
    "hash": ("hash-elements", "Hash Elements", "1.4.7", "1.4.8"),
    "wpt": ("woo-product-table", "Product Table for WooCommerce by CodeAstrology (wooproducttable.com)", "3.5.1", "3.5.2"),
    "popup": ("ays-popup-box", "Popup Box - Create Countdown, Coupon, Video, Contact Form Popups", "4.9.7", "4.9.8"),
}
CHART = ('<html><head><title>IWP DEBUG CHART</title></head><body><script>new FusionCharts({"dataSource":'
         '{"chart":{"caption":"Memory Usage in Real Time"},"data":%s}});</script></body></html>')
GPL = json.dumps([{"label": "By contrast, the GNU General Public\r\n", "value": ""}], separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "catchall":
            if url.path.endswith("debug-chart/index.php"):
                return self._send(200, CHART % GPL)
            return self._send(200, "[]")
        plugin = PLUGINS.get(PRODUCT)
        if plugin and url.path == f"/wp-content/plugins/{plugin[0]}/readme.txt":
            version = plugin[2] if VULN else plugin[3]
            return self._send(200, f"=== {plugin[1]} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Fix.\n",
                              "text/plain")
        if PRODUCT == "iwp" and url.path == "/wp-content/plugins/iwp-client/debug-chart/index.php":
            if STATE == "blocked":
                return self._send(403, "Forbidden")
            history = query.get("historyID", [""])[0]
            read = VULN and history == "x/../../../../license"
            return self._send(200, CHART % (GPL if read else "null"))
        if PRODUCT == "wpt":
            if query.get("rest_route") == ["/wp/v2/pages"]:
                if STATE in ("restricted", "blocked"):
                    return self._send(401, "{}", "application/json")
                page = {"link": "http://shop.example/our-table/",
                        "content": {"rendered": '<div class="wpt_product_table_wrapper"></div>'}}
                return self._send(200, json.dumps([page], separators=(",", ":")).replace("/", "\\/"),
                                  "application/json")
            if STATE == "blocked":
                return self._send(403, "Forbidden")
            table = "/shop/" if STATE == "restricted" else "/our-table/"
            if url.path == table:
                body = '<div class="wpt_product_table_wrapper"></div>'
                if VULN and query.get("var_dump_table") == ["sAiFul-CoDeAsTrOlOGy"]:
                    body = "<pre>object(WOO_PRODUCT_TABLE\\Inc\\Shortcode)#1 (1) {}</pre>" + body
                return self._send(200, body)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if PRODUCT == "catchall":
            return self._send(200, "[]")
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if STATE == "blocked":
            return self._send(403, "Forbidden")
        action = form.get("action", [""])[0]
        if STATE == "active" and PRODUCT == "hustle" and action == "hustle_module_form_submit":
            if VULN:
                return self._send(200, '{"success":false,"data":{"message":"Something went wrong, please try again.",'
                                       '"success":false,"errors":{"email":null},"behavior":[]}}', "application/json")
            return self._send(200, '{"success":false,"data":"Module is not active"}', "application/json")
        if STATE == "active" and PRODUCT == "hash" and action == "hash_elements_get_posts_title_by_id":
            return self._send(200, "[]" if VULN else "0")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
