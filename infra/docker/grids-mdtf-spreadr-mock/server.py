#!/usr/bin/env python3
"""Mock for CVE-2024-56008 (Spreadr), CVE-2024-39664 (Filter & Grids) and CVE-2024-50450 (MDTF).

MOCK_PRODUCT picks the plugin, MOCK_MODE the behaviour (default: vuln or patched, from MOCK_DEFAULT).
Replies follow what a real WordPress 6.7 returned for each release."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "spreadr")
MODE = os.environ.get("MOCK_MODE") or os.environ.get("MOCK_DEFAULT", "patched")

SPREADR_README = "/wp-content/plugins/spreadr-for-woocomerce/readme.txt"
MDTF_README = "/wp-content/plugins/wp-meta-data-filter-and-taxonomy-filter/readme.txt"


def spreadr_readme():
    if MODE == "other":
        return "=== Another Plugin ===\nStable tag: 1.0.0\n"
    last = {"vuln": "1.0.3", "php84": "1.0.3", "keyed": "1.0.4", "stale": "1.0.4"}.get(MODE, "1.1.0")
    if MODE == "plain":
        # 1.0.3 lists its releases without "=" headings.
        return ("=== Spreadr Woocommerce Plugin - Amazon Importer ===\nStable tag: trunk\n\n== Changelog ==\n"
                "1.0.2 - November 11, 2020\n1.0.3 - Tested up to wordpress version 5.7\n== Upgrade Notice ==\n= 1.0 =\n")
    return ("=== Spreadr Woocommerce Plugin - Amazon Importer ===\nStable tag: trunk\n\n"
            "== Changelog ==\n\n= " + last + " - December 11, 2024 =\n* Fixes\n\n= 1.0 =\n* First\n")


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
        path = urlsplit(self.path).path
        if PRODUCT == "spreadr" and path == SPREADR_README:
            return self._send(200, spreadr_readme(), "text/plain")
        if PRODUCT == "mdtf" and path == MDTF_README:
            name = "Another Plugin" if MODE == "other" else "MDTF - Meta Data and Taxonomies Filter"
            version = "1.3.3.5" if MODE == "patched" else "1.3.3.4"
            return self._send(200, "=== " + name + " ===\nStable tag: " + version + "\n", "text/plain")
        if PRODUCT == "grids" and path == "/":
            if MODE == "other":
                return self._send(200, "<html><body>Another site</body></html>")
            version = "2.8.34" if MODE in ("patched", "catchall") else "2.8.32"
            query = "" if MODE == "noasset" else "?ver=" + version
            return self._send(200, "<html><head><script>\nvar _smart_filter_object = "
                              "{\"ajax_url\":\"/wp-admin/admin-ajax.php\",\"nonce\":\"502d6ecf1b\",\"current_page\":\"1\"};\n"
                              "</script><script src=\"/wp-content/plugins/ymc-smart-filter/includes/assets/js/script.min.js"
                              + query + "\"></script></head><body></body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action", [""])[0]
        handler = getattr(self, "_" + PRODUCT)
        return handler(action, form)

    def _spreadr(self, action, form):
        if MODE == "catchall":
            return self._send(200, "1")
        if MODE in ("other", "plain") or action != "spreadr_mark_product_available":
            return self._send(400, "0")
        if MODE in ("vuln", "php84"):
            return self._send(200, "" if MODE == "php84" else "1")
        if MODE == "keyed":
            return self._send(403, '{"message":"Invalid API Key"}', "application/json")
        return self._send(403, "Forbidden")

    def _grids(self, action, form):
        if MODE == "other" or action != "ymc_get_taxonomy":
            return self._send(400, "0")
        if MODE == "filtered":
            return self._send(403, "Forbidden")
        listing = '{"data":"[]","lists_posts":"[]","found_posts":0}'
        if MODE == "catchall":
            return self._send(200, listing, "application/json")
        # 2.8.34 wants an admin-only nonce: the public one gets the same empty reply as a wrong one.
        if MODE == "old":
            listing = '{"data":"[]","lists_posts":"[]"}'
        known = MODE in ("vuln", "noasset", "old") and form.get("nonce_code") == ["502d6ecf1b"]
        return self._send(200, listing if known else "", "application/json")

    def _mdtf(self, action, form):
        if action != "mdf_get_ajax_auto_recount_data":
            return self._send(400, "0")
        text = form.get("shortcode_txt", [""])[0]
        content = ""
        hit = re.match(r"products\]\[caption width=99 caption=(\w+)\]x\[/caption\]\[/products$", text)
        if hit and MODE == "vuln":
            content = ('[products]<figure style="width: 99px" class="wp-caption alignnone">x<figcaption '
                       'class="wp-caption-text">' + hit.group(1) + "</figcaption></figure>[/products]")
        elif hit and MODE == "woo":
            content = '<div class="woocommerce columns-4 "></div>'
        elif hit:
            content = "[products][/products]"
        # PHP's json_encode escapes slashes.
        return self._send(200, json.dumps({"form": "", "content": content}, separators=(",", ":")).replace("/", "\\/"))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
