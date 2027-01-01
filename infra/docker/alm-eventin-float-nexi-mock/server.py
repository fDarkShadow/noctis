#!/usr/bin/env python3
"""Mock for Ajax Load More, Eventin, Float Payment Gateway and Nexi XPay (CVE-2025-15525, -1766, -15513, -15565).

APP picks the plugin, MOCK_MODE vuln | patched | other, VERSION overrides the announced release,
HIDE_README=1 removes the readme.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("APP", "alm")
MODE = os.environ.get("MOCK_MODE", "patched")
HIDE_README = os.environ.get("HIDE_README") == "1"

PLUGINS = {
    "alm": ("ajax-load-more", "README.txt", "Ajax Load More", "7.8.1", "7.8.2"),
    "eventin": ("wp-event-solution", "readme.txt", "Event Manager, Events Calendar, Tickets, Registrations - Eventin",
                "4.0.24", "4.0.25"),
    "float": ("float-gateway", "readme.txt", "Float Payment Gateway", "1.1.9", "1.1.10"),
    "nexi": ("cartasi-x-pay", "README.md", "Nexi XPay", "8.3.0", "8.5.0"),
}
SLUG, README, TITLE, VULN, FIXED = PLUGINS[APP]
VERSION = os.environ.get("VERSION") or (VULN if MODE == "vuln" else FIXED)


def readme():
    if APP == "float":
        return ("=== %s ===\nStable tag: trunk\n\n== Changelog ==\n1.06 - Initial release\n"
                "1.0.21 - Updated payment options display\n%s - Latest update\n") % (TITLE, VERSION)
    return "=== %s ===\nStable tag: %s\n\n== Description ==\nTest plugin.\n" % (TITLE, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self.send(200, "<html><body>Welcome</body></html>")
        if url.path == "/wp-content/plugins/%s/%s" % (SLUG, README) and not HIDE_README:
            return self.send(200, readme(), "text/plain; charset=utf-8")
        if APP == "alm" and url.path == "/wp-admin/admin-ajax.php":
            query = parse_qs(url.query)
            if query.get("action") == ["alm_get_posts"]:
                excluded = tuple(int(p) for p in VERSION.split(".")) >= (7, 8, 2)
                restricted = "post__in:" in query.get("custom_args", [""])[0]
                total = 0 if restricted and not excluded else 3
                return self.send(200, '{"totalposts":%d}' % total, "application/json")
        if APP == "nexi" and url.path == "/":
            return self.send(200, '<html><head><script src="/wp-content/plugins/cartasi-x-pay/assets/js/xpay.js?ver=%s">'
                                  '</script></head><body>Shop</body></html>' % VERSION)
        return self.send(404, "Not Found")

    def do_PUT(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if APP == "eventin" and MODE != "other" and parse_qs(url.query).get("rest_route") == ["/eventin/v2/payment"]:
            number = tuple(int(p) for p in VERSION.split("."))
            if number >= (4, 0, 25):
                return self.send(200, '["unauthorized"]', "application/json")
            if number >= (4, 0, 15) and '"payment_status"' not in body:
                return self.send(422, '{"code":"payment_error","message":"Failed to completed your order",'
                                      '"data":{"status":422}}', "application/json")
            return self.send(200, '{"success":true,"message":"Sucessfully payment updated"}', "application/json")
        return self.send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
