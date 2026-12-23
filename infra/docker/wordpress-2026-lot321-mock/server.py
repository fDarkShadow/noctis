#!/usr/bin/env python3
"""WordPress pages for the checks of AWP Classifieds, GeekyBot, Form Maker and WeePie Cookie Allow.

WP_PRODUCT picks the plugin and WP_MODE is vuln or patched. WP_OTHER=on serves a site without the plugin,
WP_OTHER=slow one whose every answer is late. WP_PAGE=off removes the dynamic pages (only static files answer),
slow delays every search and POST alike, libs serves only third-party assets.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "awp")
MODE = os.environ.get("WP_MODE", "patched")
OTHER = os.environ.get("WP_OTHER", "")
PAGE = os.environ.get("WP_PAGE", "")

# product: (plugin folder, readme file, readme title, vulnerable version, patched version)
PLUGINS = {
    "awp": ("another-wordpress-classifieds-plugin", "README.TXT", "AWP Classifieds", "4.4.6", "4.4.6.1"),
    "geekybot-sqli": ("geeky-bot", "readme.txt", "GeekyBot - Chatbot", "1.2.0", "1.2.1"),
    "form-maker": ("form-maker", "readme.txt", "Form Maker by 10Web", "1.15.42", "1.15.43"),
    "weepie": ("wp-cookie-allow", "", "", "3.4.11", "3.4.12"),
}
SLUG, README, TITLE, VULN, FIXED = PLUGINS[PRODUCT]
VERSION = VULN if MODE == "vuln" else FIXED
BASE = f"/wp-content/plugins/{SLUG}"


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
        url = urlsplit(self.path)
        if OTHER:
            if OTHER == "slow":
                time.sleep(2)
            return self._send(200, "<html><body>A site about gardening.</body></html>")
        if README and url.path == f"{BASE}/{README}":
            return self._send(200, f"=== {TITLE} ===\nContributors: vendor\nStable tag: {VERSION}\n", "text/plain")
        if PRODUCT == "weepie" and url.path == "/":
            if PAGE == "libs":
                assets = f"<script src='{BASE}/assets/lib/js.cookie.js?ver=2.2.1'></script>"
            else:
                assets = (f"<link rel='stylesheet' href='{BASE}/modules/frontend/css/wpca-frontend.min.css?ver={VERSION}'>"
                          f"<script src='{BASE}/modules/frontend/js/wpca-frontend.min.js?ver={VERSION}'></script>")
            return self._send(200, f"<html><head>{assets}</head><body>Home</body></html>")
        if PRODUCT == "awp" and PAGE != "off" and url.path == "/classifieds/search-ads/":
            return self._search(url.query)
        return self._send(404, "Not found")

    def _search(self, query):
        args = parse_qs(query)
        keys = [k for k in args if k.startswith("regions[0][")]
        match = re.search(r"SLEEP\((\d)\)", keys[0]) if keys else None
        # 4.4.6.1 drops region keys other than country, county, state and city.
        if PAGE == "slow" and keys:
            time.sleep(3)
        elif MODE == "vuln" and match:
            time.sleep(int(match.group(1)))
        host = self.headers.get("Host", "localhost")
        return self._send(200, (
            '<html><body><form class="awpcp-search-ads-form" method="get" '
            f'action="http://{host}/classifieds/search-ads/"name="myform">'
            '<input type="hidden" name="awpcp-step" value="dosearch" /></form></body></html>'
        ))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if OTHER or PAGE == "off" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        task = form.get("task", [""])[0]
        if PRODUCT == "geekybot-sqli" and task == "saveProductAttributeToSession":
            match = re.search(r"SLEEP\((\d)\)", form.get("attributekey", [""])[0])
            if PAGE == "slow":
                time.sleep(3)
            elif MODE == "vuln" and match and "geekybot_chat_id=" in self.headers.get("Cookie", ""):
                time.sleep(int(match.group(1)))
            return self._send(200, "")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
