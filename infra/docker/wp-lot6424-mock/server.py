#!/usr/bin/env python3
# Version files and the Download After Email form handler for the lot 6424 WordPress checks.
# LOT6424_PRODUCT picks the product, LOT6424_PREFIX a sub-directory install,
# LOT6424_VARIANT: other (another product's files), noajax, noreadme,
# old (Download After Email 2.1.4: real nonce, the request is refused).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("LOT6424_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6424_PRODUCT", "")
PREFIX = os.environ.get("LOT6424_PREFIX", "")
VARIANT = os.environ.get("LOT6424_VARIANT", "")

# key: (is a theme, slug, header of the version file, last affected version, later version)
PRODUCTS = {
    "b-slider": (False, "b-slider", '=== B Slider- Gutenberg Slider Block for WP ===', "1.1.30", "2.0.0"),
    "colorway": (True, "colorway", '/*\nTheme Name: Colorway\nAuthor: InkThemes.com', "4.2.3", "4.2.4"),
    "sureforms": (False, "sureforms", '=== SureForms – Drag and Drop Form Builder for WordPress ===', "1.7.1", "1.7.2"),
    "shopmagic": (False, "shopmagic-for-woocommerce", '=== Free Follow-Up Emails & Marketing Automation for WooCommerce - ShopMagic ===', "4.5.6", "4.5.7"),
    "dae": (False, "download-after-email", '=== Download After Email - Subscribe & Download Form Plugin ===', "2.1.6", "2.1.7"),
}

ERROR = '{"type":"%s","message":"<span class=\\"dae-shortcode-register-error\\">%s<\\/span>"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PRODUCT not in PRODUCTS:
            return self._send(404, "Not found")
        theme, slug, head, last, later = PRODUCTS[PRODUCT]
        path = "%s/wp-content/%s/%s/%s" % (
            PREFIX, "themes" if theme else "plugins", slug, "style.css" if theme else "readme.txt")
        if self.path != path or VARIANT == "noreadme":
            return self._send(404, "Not found")
        if VARIANT == "other":
            head = "/*\nTheme Name: Another Theme" if theme else "=== Another Plugin ==="
        key = "Version" if theme else "Stable tag"
        if VARIANT == "old":
            last = "2.1.4"
        self._send(200, "%s\n%s: %s\n" % (head, key, last if VULN else later))

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if (PRODUCT != "dae" or self.path != PREFIX + "/wp-admin/admin-ajax.php"
                or form.get("action") != ["dae_send_downloadlink"] or VARIANT in ("other", "noajax")):
            return self._send(400, "0")
        if VARIANT == "old":
            return self._send(403, "-1")
        if VULN:
            body = ERROR % ("empty", "Please make sure all fields are filled in correctly.")
        else:
            body = ERROR % ("missing", "There is currently no download file available.")
        self._send(200, body, "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
