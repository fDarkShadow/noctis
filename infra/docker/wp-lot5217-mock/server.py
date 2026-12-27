#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2024-11809 (Primer MyData) and CVE-2024-11810 (PayGreen Payment Gateway).
# MOCK_PRODUCT picks one. MOCK_MODE: vuln, patched, other (another product), noreadme (flaw present, readme blocked),
# noactive (affected release, plugin code not running), echo (every address prints the request values raw).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "paygreen")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PRODUCTS = {
    # MOCK_PRODUCT: (folder, readme file, readme title, affected version, fixed version)
    "paygreen": ("paygreen-payment-gateway", "readme.txt", "PayGreen Payment Gateway", "1.0.26", "1.0.27"),
    "primer": ("primer-mydata", "README.txt", "Primer MyData for Woocommerce", "4.2.1", "4.2.2"),
}
FOLDER, README_NAME, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION
README = f"/wp-content/plugins/{FOLDER}/{README_NAME}"
TEMPLATE = f"/wp-content/plugins/{FOLDER}/public/partials/gr_invoicetemplate_defaultA4.php"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    return f"\ufeff=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


def page(path, query):
    """The plugin page that reflects, or None when the request does not reach it."""
    if MODE in ("other", "noactive"):
        return None
    if PRODUCT == "paygreen":
        if path != "/" or "pgaction" not in query or "message_id" not in query:
            return None
        value = query["message_id"][0]
        if PATCHED_IMAGE:
            value = html.escape(value)
        return ('<main id="main" class="site-main" role="main">\n<h2>An error occurred while processing your order.'
                f'</h2>\n<p>Details : {value}</p>\n</main>')
    if path != TEMPLATE:
        return None
    value = query.get("img_src", [""])[0]
    if PATCHED_IMAGE:
        value = "http://" + "".join(c for c in value if c not in '"<>')
    return f'<td class="logo_container"><img src="{value}" alt=""  class="logo_img"></td><span>{{ISSUER_NAME}}</span>'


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
        path = unquote(url.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            values = " ".join(v[0] for v in query.values())
            return self._send(200, f'<main id="main" class="site-main" role="main"><p>{values}</p></main>')
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == README and MODE != "noreadme":
            return self._send(200, readme(), "text/plain")
        found = page(path, query)
        if found:
            return self._send(200, found)
        if path == "/":
            return self._send(200, "<title>Just another WordPress site</title>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
