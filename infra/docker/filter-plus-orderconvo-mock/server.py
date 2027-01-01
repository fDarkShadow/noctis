#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2025-13314/13317/13318/13381/13389 (LOT_PRODUCT picks one).

LOT_MODE vuln/patched follows the replies of the official releases. LOT_VARIANT: version (routes closed, old readme),
assets (no readme, only the plugin's own asset ?ver=),
nononce (old releases that check no token), catchall (every address gives the same positive looking reply),
other (another site)."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "filterplus")
VARIANT = os.environ.get("LOT_VARIANT", "")
NONCE = "0a1b2c3d4e"
# slug, readme file, readme title, last affected release, first fixed release
PRODUCTS = {
    "filterplus": ("filter-plus", "readme.txt", "Product Filtering by Categories, Tags, Price Range for WooCommerce - Filter Plus", "1.1.6", "1.1.8"),
    "abc": ("appointment-booking-calendar", "README.txt", "Appointment Booking Calendar", "1.3.96", "1.3.97"),
    "bccf": ("booking-calendar-contact-form", "README.txt", "Booking Calendar Contact Form", "1.2.60", "1.2.61"),
    "ays": ("ays-chatgpt-assistant", "README.txt", "AI ChatBot with ChatGPT and Content Generator by AYS", "2.7.0", "2.7.1"),
    "orderconvo": ("admin-and-client-message-after-order-for-woocommerce", "readme.txt",
                   "Admin and Customer Messages After Order for WooCommerce: OrderConvo", "14", "15.1"),
}
SLUG, README, TITLE, LAST, FIXED = PRODUCTS[PRODUCT]
VERSION = LAST if VULN else FIXED
OPEN = VULN and VARIANT not in ("version", "assets")
JSON = "application/json; charset=UTF-8"


def home():
    body = "<html><head>"
    if VARIANT == "assets":
        name = {"filterplus": "js/search-filter.js", "ays": "js/chatgpt-assistant-public.js"}.get(PRODUCT)
        if name:
            base = "public" if PRODUCT == "ays" else "assets"
            body += '<script src="/wp-content/plugins/%s/%s/%s?ver=%s"></script>' % (SLUG, base, name, VERSION)
            body += '<script src="/wp-includes/js/jquery/jquery.min.js?ver=1.0.1"></script>'
    if PRODUCT == "ays" and VARIANT not in ("version", "assets"):
        settings = base64.b64encode(json.dumps({"ajaxUrl": "/wp-admin/admin-ajax.php", "nonce": NONCE}, separators=(",", ":")).encode()).decode()
        body += '<script>var AysChatGPTChatSettings = ["%s"];</script>' % settings
    return 200, body + "</head><body>shop</body></html>", "text/html; charset=UTF-8"


def readme():
    if PRODUCT == "orderconvo" and VULN:  # markdown header of releases up to 14
        return 200, "===%s===\n**Stable tag**: %s  \n" % (TITLE, VERSION), "text/plain"
    return 200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION), "text/plain"


def ajax(form):
    action = form.get("action", "")
    if PRODUCT == "filterplus" and action == "add_filter_options" and OPEN:
        return 200, '{"message":"Security check failed","code":401}', JSON
    if PRODUCT == "ays" and action == "ays_chatgpt_admin_ajax" and form.get("function") == "ays_chatgpt_save_wp_media":
        if OPEN and (form.get("nonce") == NONCE or VARIANT == "nononce") and not form.get("image_url"):
            return 200, '{"status":false,"message":"Invalid image URL provided"}', JSON
        return 200, '{"success":false,"data":{"message":"Request failed","error":[]}}', JSON
    if PRODUCT == "ays" and action == "ays_chatgpt_admin_ajax":  # unknown function name
        return 200, "[]", JSON
    return 400, "0", "text/html; charset=UTF-8"


def rest(route):
    if PRODUCT == "orderconvo" and route == "/wooconvo/v1/get-admin-meta":
        if OPEN:
            return 200, '{"success":true,"data":"[{\\"id\\":\\"enable_msg_count_display\\"}]"}', JSON
        return 401, '{"code":"rest_forbidden","message":"Authentication required.","data":{"status":401}}', JSON
    return 404, '{"code":"rest_no_route"}', JSON


def route(method, path, query, form):
    if VARIANT == "other":
        return 404, "Not found", "text/html"
    if VARIANT == "catchall":  # every address answers the same positive looking JSON
        return 200, '{"success":true,"status":false,"message":"Security check failed","code":401}', JSON
    if method == "POST":
        return ajax(form) if path == "/wp-admin/admin-ajax.php" else (404, "Not found", "text/html")
    if "rest_route" in query:
        return rest(query["rest_route"])
    if path == "/wp-content/plugins/%s/%s" % (SLUG, README) and VARIANT != "assets":
        return readme()
    if path == "/":
        return home()
    return 404, "Not found", "text/html"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method, form):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        self._send(*route(method, url.path, query, form))

    def do_GET(self):
        self._handle("GET", {})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        self._handle("POST", {k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
