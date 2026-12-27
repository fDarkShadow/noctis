#!/usr/bin/env python3
"""WordPress mock for CVE-2024-24847, -24848, -24866, -24877 and -24878 (MOCK_PRODUCT picks the plugin)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("WP_LOT5026_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "assets": no readme, version only on the home page; "libs": only bundled libraries on the home page;
# "noexample": the sample page is blocked; "escaped": the sample page escapes its input
SOURCE = os.environ.get("MOCK_SOURCE", "")

PLUGINS = {
    # product: (slug, readme name, title, extra text, vulnerable, fixed, changelog style, home assets)
    "calculatorpro": ("calculatorpro-calculators", "readme.txt", "Plugin Name",
                      "The CalculatorPro Calculator plugin brings calculators to WordPress.", "1.1.7", "1.1.8", True, []),
    "ptsignups": ("ptoffice-sign-ups", "readme.txt",
                  "PT Sign Ups - Beautiful volunteer sign ups and management made easy", "", "1.0.4", "1.0.5", False, []),
    "biteship": ("biteship", "README.txt", "Biteship: Plugin Ongkos Kirim Kurir Instant, Reguler, Kargo", "",
                 "2.2.24", "2.2.25", False, ["public/css/biteship-public.css", "public/js/biteship-public.js"]),
    "wonderslider": ("wonderplugin-slider-lite", "readme.txt", "Wonder Slider Lite", "", "13.9", "14.0", True,
                     ["engine/wonderpluginsliderengine.css", "engine/wonderpluginslider.js"]),
    "ctt": ("portugal-ctt-tracking-woocommerce", "readme.txt", "Portugal CTT Tracking for WooCommerce", "",
            "2.1", "2.2", False, []),
}
EXAMPLE = ("/wp-content/plugins/portugal-ctt-tracking-woocommerce/includes/simplehtmldom_1_9/example/scraping/"
           "example_scraping_general.php")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, readme, title, extra, vuln, fixed, changelog, assets = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        path = self.path.split("?")[0]
        if path == f"/wp-content/plugins/{slug}/{readme}" and SOURCE not in ("assets", "libs"):
            stable = "trunk" if changelog else version
            log = f"\n== Changelog ==\n\n= {version} =\n* Release\n\n= 1.0 =\n* First\n" if changelog else ""
            return self._send(200, f"=== {title} ===\nStable tag: {stable}\n\n{extra}\n{log}", "text/plain")
        if path == "/":
            links = [f"/wp-content/plugins/{slug}/js/jquery-ui.min.js?ver=1.0.1"]
            if SOURCE != "libs":
                links += [f"/wp-content/plugins/{slug}/{a}?ver={version}" for a in assets]
            tags = "".join(f'<script src="{u}"></script>\n' for u in links)
            return self._send(200, f"<html><head>{tags}</head><body>Shop</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if PRODUCT == "ctt" and SOURCE != "noexample" and self.path == EXAMPLE:
            # 2.2 removed the sample folder; the escaping variant stands for a hardened copy
            search = parse_qs(raw).get("search", [""])[0]
            if SOURCE == "escaped":
                search = html.escape(search)
            elif not VULN:
                return self._send(404, "Not found")
            return self._send(200, '<form method="post">\n\tURL: <input name="url" type="text" value=""/><br/>\n'
                                   f'\tSearch: <input name="search" type="text" value="{search}"/>\n</form>\n')
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
