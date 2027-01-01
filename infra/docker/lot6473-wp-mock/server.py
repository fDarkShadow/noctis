#!/usr/bin/env python3
"""WordPress mock for the CVE-2025-14913/14938/14948/14971/14978 feeds.

WP_PRODUCT: fpsm | listeo | mootp | invoice | peach
WP_MODE:    vuln | patched
WP_VARIANT: other (product absent) | refused (vuln release, probe refused: version reported)
            | noform (FPSM: no page shows the form, version reported)
            | catchall (patched release, every POST gets the probe's success answer)
            | libsonly (Listeo: library links only)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")
VULN = os.environ.get("WP_MODE", "patched") == "vuln" and VARIANT != "catchall"
NONCE = "0a1b2c3d4e"

# slug, readme file, name line, last affected release, fixed release
PLUGINS = {
    "fpsm": ("frontend-post-submission-manager-lite", "readme.txt",
             "Frontend Post Submission Manager Lite - Frontend Posting WordPress Plugin", "1.2.6", "1.2.7"),
    "mootp": ("miniorange-sms-order-notification-otp-verification", "readme.txt",
              "miniOrange OTP Verification and SMS Notification for WooCommerce", "4.3.8", "4.3.9"),
    "invoice": ("invoice-payment-for-woocommerce", "README.txt", "Link Invoice Payment for WooCommerce",
                "2.8.0", "2.8.1"),
    "peach": ("peachpay-for-woocommerce", "readme.txt",
              "PeachPay \u2014 Payments & Express Checkout for WooCommerce", "1.119.7", "1.119.9"),
}

# status and body of the probed handler when it runs for a visitor
REACHED = {
    "fpsm": (200, '{"status":403,"messsage":"Unauthorized access"}'),
    "mootp": (403, "-1"),
    "invoice": (400, json.dumps({"error": "ID da ordem parcial \u00e9 obrigat\u00f3rio."})),
    "peach": (404, '{"error":"Order not found"}'),
}
# and on the fixed release
DENIED = {
    "fpsm": (200, "No script kiddies please!!"),
    "mootp": (400, "0"),
    "invoice": (403, '{"code":"invalid_nonce","message":"Nonce inv\\u00e1lido","data":{"status":403}}'),
    "peach": (401, '{"error":"Invalid signature"}'),
}
NO_ROUTE = (404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}')


def asset(path, v):
    return '<script src="/wp-content/plugins/%s?ver=%s"></script>' % (path, v)


def home():
    if VARIANT == "other":
        tags = asset("other-plugin/assets/js/frontend.js", "1.0.0")
    elif PRODUCT == "listeo":
        tags = asset("listeo-core/assets/js/select2.min.js", "1.0.0")
        if VARIANT != "libsonly":
            tags += asset("listeo-core/assets/css/listeo-core.css", "6.8.1")
            tags += asset("listeo-core/assets/js/frontend.js", "2.0.27" if VULN else "2.0.28")
    else:
        tags = ""
    link = '<a href="/submit/">Submit a post</a>' if PRODUCT == "fpsm" and VARIANT not in ("other", "noform") else ""
    return "<html><head>%s</head><body>%s</body></html>" % (tags, link)


def form_page():
    return ('<html><body><script>var fpsml_js_obj = {"ajax_url":"\\/wp-admin\\/admin-ajax.php",'
            '"ajax_nonce":"%s","translation_strings":{}};</script></body></html>' % NONCE)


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
        path = urlsplit(self.path).path
        plugin = PLUGINS.get(PRODUCT)
        if path == "/":
            return self._send(200, home())
        if plugin and VARIANT != "other":
            slug, name_file, name, last, fixed = plugin
            if path == "/wp-content/plugins/%s/%s" % (slug, name_file):
                v = last if VULN else fixed
                if PRODUCT == "peach" and VARIANT == "refused":
                    v = "1.119.8"  # affected per the advisory, but refuses the signature
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, v), "text/plain; charset=UTF-8")
            if PRODUCT == "fpsm" and VARIANT != "noform" and path == "/submit/":
                return self._send(200, form_page())
        self._send(404, "Not found")

    def _reached(self, path, query, body):
        """Whether the request is the one the probed handler serves."""
        route = query.get("rest_route", [""])[0]
        if PRODUCT == "fpsm":
            return (path == "/wp-admin/admin-ajax.php" and body.get("action") == ["fpsml_media_delete_action"]
                    and body.get("_wpnonce") == [NONCE])
        if PRODUCT == "mootp":
            return (path == "/wp-admin/admin-ajax.php" and body.get("action") == ["mo_wc_notification_enable"]
                    and "option" in body)
        if PRODUCT == "invoice":
            return route == "/invoice_payments/cancel_partial_payment"
        if PRODUCT == "peach":
            return (route == "/peachpay/v1/convesiopay/webhook"
                    and self.headers.get("x-convesiopay-hmacsha256-signature") is not None)
        return False

    def do_POST(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        body = parse_qs(raw)
        if PRODUCT in REACHED and VARIANT == "catchall":
            return self._send(*REACHED[PRODUCT])
        if PRODUCT in REACHED and VARIANT != "other" and self._reached(url.path, query, body):
            return self._send(*(REACHED if VULN and VARIANT != "refused" else DENIED)[PRODUCT])
        if url.path == "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        self._send(*NO_ROUTE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
