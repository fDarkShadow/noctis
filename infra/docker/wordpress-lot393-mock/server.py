#!/usr/bin/env python3
"""WordPress plugins of the lot 393 tests.

LOT393_PRODUCT: cf7post | thrive | byteflows | xendit | wpfts
LOT393_MODE:    vuln | patched
LOT393_VARIANT: "" | old (xendit 5.x readme, the callback would save the payload) | other (another product) | asset (version only in a page asset) | nohook (the request gives no verdict)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

PRODUCT = os.environ.get("LOT393_PRODUCT", "cf7post")
VULN = os.environ.get("LOT393_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT393_VARIANT", "")

# slug, readme file, readme title, own asset, vulnerable version, fixed version
PRODUCTS = {
    "cf7post": ("post-my-contact-form-7", "README.txt", "Post My CF7 Form", "public/js/cf7-2-post-public.js", "6.2.0", "7.0.0"),
    "thrive": ("thrive-product-manager", "readme.txt", "Thrive Product Manager", "js/admin.js", "10.9.2", "10.9.2.1"),
    "byteflows": ("byteflows-travel-hotel-booking", "readme.txt", "Byteflows Travel & Hotel Booking", "assets/js/public/app.js", "1.0.0", "1.0.1"),
    "xendit": ("woo-xendit-virtual-accounts", "readme.txt", "Xendit Payment", "assets/js/frontend/xendit.min.js", "7.1.0", "7.2.1"),
    "wpfts": ("fulltext-search", "readme.txt", "WP Fast Total Search - The Power of Indexed Search", "js/wpfts_autocomplete.js", "1.80.280", "1.81.282"),
}
SLUG, README, TITLE, ASSET, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = VULN_VERSION if VULN else FIXED_VERSION
if VARIANT == "old":
    VERSION = "5.1.2"
BASE = "/wp-content/plugins/%s/" % SLUG


def files():
    jquery = '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
    if VARIANT == "other":
        return {"/": "<html>" + jquery + '<script src="/wp-content/plugins/another/js/app.js?ver=1.0.0"></script></html>',
                BASE + README: "=== Another Plugin ===\nStable tag: 1.0.0\n"}
    home = "<html>" + jquery + '<script src="%sassets/vendor/swiper.js?ver=1.0.0"></script>' % BASE
    if PRODUCT == "byteflows":
        home += ('<script>var wptmData = {"ajaxUrl":"http:\\/\\/x\\/wp-admin\\/admin-ajax.php","restUrl":"x",'
                 '"nonce":"24c2879a62","searchNonce":"fb2ada958f"};</script>')
    home += '<script src="%s%s?ver=%s"></script></html>' % (BASE, ASSET, VERSION)
    if VARIANT == "asset":
        return {"/": home}
    return {"/": home, BASE + README: "=== %s ===\nContributors: x\nStable tag: %s\n" % (TITLE, VERSION)}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        body = FILES.get(self.path.split("?", 1)[0])
        self._send(200 if body is not None else 404, body if body is not None else "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        js = "application/json; charset=utf-8"
        hook = VARIANT not in ("other", "nohook", "asset")
        if PRODUCT == "byteflows" and self.path == "/wp-admin/admin-ajax.php" and form.get("action") == "wptm_process_payment":
            if form.get("nonce") != "24c2879a62":
                return self._send(403, "-1")
            if not hook:
                return self._send(200, '{"success":false,"data":{"message":"Payment method not available."}}', js)
            if VULN and form.get("booking_id") == "0":
                return self._send(200, '{"success":false,"data":{"success":false,"message":"Invalid booking."}}', js)
            return self._send(200, '{"success":false,"data":{"message":"You are not allowed to pay for this booking."}}', js)
        if PRODUCT == "xendit" and self.path == "/?wc-api=wc_xendit_oauth" and hook:
            if '"oauth_data"' not in raw or "<noctis>" not in raw:
                return self._send(200, "unexpected payload")
            code, msg = (("INVALID_OAUTH_RESPONSE", "Invalid OAuth response") if VULN
                         else ("VALIDATE_KEY_MISMATCH", "Validation key is mismatch"))
            return self._send(400, '{\n    "error_code": "%s",\n    "message": "%s"\n}' % (code, msg), js)
        if PRODUCT == "wpfts" and self.path == "/wp-admin/admin-ajax.php" and form.get("action") == "wpfts_autocomplete":
            true = VULN and hook and form.get("form_data[sentence]") == "1" and form.get("form_data[s]", "").endswith('" or 1=1 or "x')
            return self._send(200, '[{"label":"Sample Page","link":"http:\\/\\/x\\/?page_id=2"}]' if true else "[]", js)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
