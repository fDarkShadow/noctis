#!/usr/bin/env python3
"""WordPress mock for the lot 4092 tests: Tutor LMS, Tutor LMS Pro, Droip, TI WooCommerce Wishlist.

LOT4092_PRODUCT: tutor | tutor-pro | droip | wishlist. LOT4092_MODE: vuln | patched.
LOT4092_VARIANT: "other" (another plugin's readme), "php8" (tutor: the rating value is rejected),
"php8_no_readme" (both), "stale_asset" (droip: fixed readme, old asset version),
"no_readme" (droip: version only on the asset; tutor: readme blocked), "libs_only" (droip: only bundled libraries).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT4092_PRODUCT", "")
VULN = os.environ.get("LOT4092_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT4092_VARIANT", "")
NONCE = "63c08e5ae5"

# product -> (slug, readme title, vulnerable version, fixed version)
PLUGINS = {
    "tutor": ("tutor", "Tutor LMS - eLearning and online course solution", "2.7.6", "2.7.7"),
    "tutor-pro": ("tutor-pro", "Tutor LMS - eLearning and online course solution", "2.7.0", "2.7.1"),
    "droip": ("droip", "Droip", "1.1.1", "2.5.2"),
    "wishlist": ("ti-woocommerce-wishlist", "TI WooCommerce Wishlist", "2.9.1", "2.9.2"),
}

WIZARD = ('<html><head><title>TI Wishlist &rsaquo; Introduction</title></head>'
          '<body class="tinvwl-wizard wp-core-ui"><h1 class="tinvwl-title">Welcome!</h1></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        slug, title, old, new = PLUGINS[PRODUCT]
        version = old if VULN else new
        if url.path == f"/wp-content/plugins/{slug}/readme.txt":
            if VARIANT in ("no_readme", "libs_only", "php8_no_readme"):
                return self._send(403, "Forbidden")
            if VARIANT == "other":
                title = "Some Other Plugin"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* x\n", "text/plain")
        if url.path == "/wp-admin/admin-post.php" and PRODUCT == "wishlist":
            wizard = VULN and VARIANT != "other" and parse_qs(url.query).get("page") == ["tinvwl-wizard"]
            return self._send(200, WIZARD if wizard else "")
        if url.path != "/":
            return self._send(404, "Not found")
        head = ""
        if PRODUCT == "tutor" and VARIANT != "other":
            head = f'<script>var _tutorobject = {{"tutor_url":"x","nonce_key":"_tutor_nonce","_tutor_nonce":"{NONCE}"}};</script>'
            head += f'<meta name="generator" content="TutorLMS {version}" />'
        if PRODUCT == "droip" and VARIANT != "other":
            head = '<script src="/wp-content/plugins/droip/assets/lib/swiper.min.js?ver=1.0.0"></script>'
            if VARIANT != "libs_only":
                head += f'<script src="/wp-content/plugins/droip/public/droip.min.js?ver={"1.0.0" if VARIANT == "stale_asset" else version}"></script>'
        return self._send(200, f"<html><head>{head}</head><body>Home</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if PRODUCT != "tutor" or VARIANT == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if form.get("action") != ["load_filtered_instructor"] or form.get("_tutor_nonce") != [NONCE]:
            return self._send(400, "0")
        rating = (form.get("rating_filter") or [""])[0]
        # One approved instructor without any rating: a numeric filter hides them, an injected true condition
        # ("N OR x") lists them again.
        listed = not rating
        if rating and VARIANT.startswith("php8") and not rating.isdigit():
            listed = True
        elif VULN and re.match(r"^\d+ OR \d+(=|>)\d+$", rating):
            listed = True
        item = '<div class=\\"tutor-instructor-list-item\\">Teacher<\\/div>'
        empty = '<div class=\\"tutor-empty-state\\">No Instructor Found<\\/div>'
        html = '<div class=\\"tutor-instructor-list-wrapper\\">' + (item if listed else empty) + "<\\/div>"
        return self._send(200, '{"success":true,"data":{"html":"' + html + '"}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
