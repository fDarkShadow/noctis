#!/usr/bin/env python3
"""WordPress plugins of lot 497 (readme.txt, Store API and the expivi PDF request).

LOT497_PRODUCT: blocksy-companion | extensions-for-cf7 | expivi
LOT497_MODE:    vuln (last affected version) | patched (first fixed version)
LOT497_VARIANT: "" | other (another plugin at the same path) | noproduct (expivi, empty catalogue) |
                echo (expivi: the request is reflected, nothing runs) |
                blocked (expivi: the POST is refused)
LOT497_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT497_PRODUCT", "blocksy-companion")
VULN = os.environ.get("LOT497_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT497_VARIANT", "")
PREFIX = os.environ.get("LOT497_PREFIX", "")

# product -> (readme title, last affected, first fixed)
PLUGINS = {
    "blocksy-companion": ("Blocksy Companion", "2.1.58", "2.1.59"),
    "extensions-for-cf7": ("Extensions For CF7 (Contact form 7 Database, Conditional Fields and Redirection)",
                           "3.4.5", "3.4.6"),
    "expivi": ("3D Product configurator for WooCommerce", "2.16.2", "2.16.3"),
}
TITLE, LAST, FIXED = PLUGINS[PRODUCT]
if VARIANT == "other":
    TITLE = "Another Plugin"
README = "=== %s ===\nContributors: example\nStable tag: %s\nLicense: GPLv2\n" % (TITLE, LAST if VULN else FIXED)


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
        if url.path == PREFIX + "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(200, README, "text/plain")
        if PRODUCT == "expivi" and url.path == PREFIX + "/" and "wc/store/v1/products" in url.query:
            return self._send(200, "[]" if VARIANT == "noproduct" else '[{"id":10,"name":"Chair"}]', "application/json")
        return self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8", "replace")
        if PRODUCT != "expivi" or urlsplit(self.path).path != PREFIX + "/":
            return self._send(404, "Not found")
        if VARIANT == "blocked":
            return self._send(403, "Forbidden")
        if VARIANT == "echo":
            return self._send(200, raw)
        form = parse_qs(raw)
        image = form.get("xpv_image", [""])[0]
        m = re.search(r"<script type=text/php>die\(((?:chr\(\d+\)\.)+)\((\d+)\*(\d+)\)\.chr\((\d+)\)\);</script>", image)
        if VULN and m and form.get("xpv_submit_id") == ["xpv_submit_pdf"] and '"wp_product_id":10' in form["xpv_configuration"][0]:
            text = "".join(chr(int(c)) for c in re.findall(r"\d+", m.group(1)))
            return self._send(200, text + str(int(m.group(2)) * int(m.group(3))) + chr(int(m.group(4))))
        return self._send(200, "<html><body>shop</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
