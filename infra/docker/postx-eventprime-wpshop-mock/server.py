#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "postx")
VULN = os.environ.get("LOT2391_MODE", "patched") == "vuln"
VARIANT = os.environ.get("VARIANT", "")
NONCE = "0123456789"

# slug, readme title, vulnerable version, fixed version, asset name
PRODUCTS = {
    "postx": ("ultimate-post", "Post Grid Gutenberg Blocks - PostX", "5.0.3", "5.0.4", "assets/js/ultp.min.js"),
    "eventprime": ("eventprime-event-calendar-management", "EventPrime - Events Calendar", "4.2.6.0", "4.2.7.0",
                   "public/js/em-public.js"),
    "wedesigntech": ("wedesigntech-ultimate-booking-addon", "WeDesignTech Ultimate Booking Addon", "1.0.3", "1.0.4",
                     "assets/js/wdt-booking.js"),
    "ufa": ("wp-upload-files-anywhere", "Upload Files Anywhere", "2.8", "2.9", "assets/js/wpufa-front.js"),
    "wpshop": ("wpshop", "WPshop 2 - E-Commerce", "2.6.1", "2.6.2", "asset/js/global.js"),
}
SLUG, TITLE, OLD, NEW, ASSET = PRODUCTS[PRODUCT]
VERSION = OLD if VULN or VARIANT == "backport" else NEW


def home():
    page = '<html><head><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
    if VARIANT == "libs":
        page += '<script src="/wp-content/plugins/%s/assets/libs/swiper.min.js?ver=1.0.0"></script>' % SLUG
    elif VARIANT != "other":
        page += '<script src="/wp-content/plugins/%s/%s?ver=%s"></script>' % (SLUG, ASSET, VERSION)
    if PRODUCT == "postx" and VARIANT != "nononce":
        page += ('<script>var ultp_data_frontend = {"url":"\\/wp-content\\/plugins\\/ultimate-post\\/",'
                 '"active":"","security":"%s","dark_logo":""};</script>' % NONCE)
    return page + "</head><body>noctis mock</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, home())
        elif path == "/wp-content/plugins/%s/readme.txt" % SLUG and VARIANT not in ("asset", "libs"):
            title = "Another Plugin" if VARIANT == "other" else TITLE
            # the real wpshop readme opens with a BOM and no "===" header
            head = "\ufeff%s" % title if PRODUCT == "wpshop" else "=== %s ===" % title
            self._send(200, "%s\nStable tag: %s\n" % (head, VERSION), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action", "")
        fixed = not VULN
        js = "application/json"
        if PRODUCT == "postx" and action.startswith("ultp_"):
            if form.get("wpnonce") != NONCE or VARIANT == "stalenonce":
                return self._send(200, "0")
            if action == "ultp_adv_filter":
                return self._send(200, '{"success":true,"data":{"filteredData":null}}', js)
            if action == "ultp_next_prev":
                if fixed:
                    return self._send(200, '{"success":false,"data":{"message":"Post not found"}}', js)
                return self._send(200, "0")
        if PRODUCT == "eventprime" and action == "ep_paypal_sbpr":
            msg = "Security check failed. Please refresh the page and try again later." if fixed else "Something went wrong"
            if VARIANT == "translated":
                msg = "Une erreur est survenue"
            return self._send(200, '{"success":false,"data":{"error":"%s"}}' % msg, js)
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
