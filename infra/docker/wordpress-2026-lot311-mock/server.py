#!/usr/bin/env python3
"""WordPress mock for the CVE-2026-4003 / 3396 / 34424 / 3360 tests.

LOT311_PRODUCT picks the plugin, LOT311_MODE (vuln|patched) its release,
LOT311_VARIANT: "readme_only" (behaviour unreachable, only the readme answers),
"other" (another plugin's readme), "catchall" (answers without evaluating anything).
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT311_PRODUCT", "")
VULN = os.environ.get("LOT311_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT311_VARIANT", "")

# product -> (slug, readme file, title, vulnerable version, fixed version)
READMES = {
    "userspn": ("userspn", "README.txt", "Users manager - PN", "1.1.15", "1.1.20"),
    "wcapf": ("wc-ajax-product-filter", "readme.txt", "WCAPF - WooCommerce Ajax Product Filter", "4.2.3", "4.3.0"),
    "slider": ("nextend-smart-slider3-pro", "readme.txt", "Smart Slider 3", "3.5.1.35", "3.5.1.36"),
    "tutor": ("tutor", "readme.txt", "Tutor LMS - eLearning and online course solution", "3.9.7", "3.9.8"),
}
NONCE = "0a1b2c3d4e"


def shop(products):
    items = "".join('<li class="product type-product">Widget</li>' for _ in range(products))
    return f'<html><body class="woocommerce"><ul>{items}</ul></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        slug, readme, title, old, new = READMES[PRODUCT]
        if url.path == f"/wp-content/plugins/{slug}/{readme}":
            if VARIANT == "other":
                title = "Some Other Plugin"
            version = old if VULN else new
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* x\n", "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        query = parse_qs(url.query)
        if PRODUCT == "wcapf" and query.get("post_type") == ["product"]:
            if VARIANT == "catchall":
                return self._send(200, shop(3))
            if VARIANT == "readme_only":
                return self._send(200, shop(3))
            value = query.get("post-author", [""])[0]
            injected = re.fullmatch(r"\d+'\)? OR \(?'a'='([ab])", value)
            if VULN and injected:
                return self._send(200, shop(3 if injected.group(1) == "a" else 0))
            return self._send(200, shop(0 if value else 3))
        if PRODUCT == "slider" and self.headers.get("X-Cache-Status") == "nw9xQmK4":
            command = base64.b64decode(self.headers.get("X-Cache-Key", "")).decode("latin-1")
            if VARIANT == "catchall":
                # Echoes what it was sent: the computed result never appears.
                return self._send(200, command, "text/plain")
            match = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", command)
            if VULN and not VARIANT and match:
                return self._send(200, f"NOCTIS{int(match[1]) * int(match[2])}\n", "text/plain")
        if PRODUCT == "tutor" and VARIANT != "readme_only":
            return self._send(200, f'<script>var _tutorobject = {{"nonce_key":"_tutor_nonce","_tutor_nonce":"{NONCE}"}};</script>')
        return self._send(200, "<html><body>Home</body></html>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = parse_qs(body)
        if PRODUCT == "tutor" and VARIANT != "readme_only" and form.get("tutor_action") == ["tutor_pay_incomplete_order"]:
            # Messages are localised (French here): only the order number tells the releases apart.
            looked_up = VULN and not VARIANT and form.get("_tutor_nonce") == [NONCE]
            order = int(form.get("order_id", ["0"])[0]) if looked_up else 0
            message = "Commande%20introuvable" if looked_up else "Veuillez%20vous%20connecter"
            location = f"/?tutor_order_placement=failed&order_id={order}&error_message={message}"
            return self._send(302, headers=[("Location", location)])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
