#!/usr/bin/env python3
"""WordPress mock for CVE-2024-32558, -32559, -32563, -32567 and -32568 (LOT_PRODUCT picks the plugin)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5052_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "other": the readme belongs to another plugin; "no_page": the form's page does not exist;
# "escaped": the form exists but escapes its input
VARIANT = os.environ.get("LOT_VARIANT", "")

PLUGINS = {
    # product: (slug, readme file, readme title, vulnerable, fixed)
    "ecommerce": ("ecommerce-product-catalog", 'readme.txt', "eCommerce Product Catalog Plugin for WordPress", "3.3.32", "3.3.33"),
    "redirect404": ("wp-404-auto-redirect-to-similar-post", 'readme.txt', "WP 404 Auto Redirect to Similar Post", "1.0.4", "1.0.5"),
    "vikbooking": ("vikbooking", 'readme.txt', "VikBooking Hotel Booking Engine & PMS", "1.6.7", "1.6.8"),
    "directorypress": ("directorypress", 'README.txt', "DirectoryPress - Business Directory And Classified Ad Listing", "3.6.7", "3.6.8"),
    "wp2fa": ("wp-2fa", 'readme.txt', "WP 2FA - Two-factor authentication for WordPress", "2.6.2", "2.6.3"),
}
# product: (page path, search term finding it, field, extra markup)
FORMS = {
    "ecommerce": ("/order-form/", "cart_submit_form", "cart_name",
                  '<div id="shopping-cart-submit-container"><input type="hidden" name="cart_type" value="order">'),
    "directorypress": ("/join/", "directorypress_registration", "fname",
                       '<div class="directorypress-default-registration-form">'),
}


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

    def _form(self, value):
        _, _, field, head = FORMS[PRODUCT]
        attr = "" if value is None else f' value="{value}"'
        return self._send(200, f'<html><body>{head}<form method="post">'
                               f'<input class="input" type="text" name="{field}"{attr} /></form></div></body></html>')

    def do_GET(self):
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, readme, title, vuln, fixed = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"/wp-content/plugins/{slug}/{readme}":
            if VARIANT == "other":
                title, version = "Some Other Plugin", "1.0"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\nDescription.\n", "text/plain")
        if PRODUCT in FORMS and VARIANT != "no_page":
            page, term, _, _ = FORMS[PRODUCT]
            if query.get("rest_route") == ["/wp/v2/pages"]:
                link = f"http://{self.headers.get('Host')}{page}".replace("/", "\\/")
                found = f'[{{"link":"{link}"}}]' if query.get("search") == [term] else "[]"
                return self._send(200, found, "application/json")
            if url.path == page:
                return self._form(None)
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if PRODUCT not in FORMS or VARIANT == "no_page" or urlsplit(self.path).path != FORMS[PRODUCT][0]:
            return self._send(404, "Not found")
        value = parse_qs(body).get(FORMS[PRODUCT][2], [None])[0]
        if value is not None:
            # WordPress slashes request values before the plugin prints them.
            value = value.replace("\\", "\\\\").replace('"', '\\"')
            if VARIANT == "escaped":
                value = html.escape(value, quote=True)
            elif not VULN:
                value = html.escape(value, quote=True) if PRODUCT == "ecommerce" else None
        return self._form(value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
