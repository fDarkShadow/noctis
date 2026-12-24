#!/usr/bin/env python3
"""WordPress stand-in for CVE-2025-25150, 26535, 26875 and 26941.

LOT2236_MODE: vuln (injections answer), vulnver (old releases, injection routes unreachable),
patched (fixed releases), other (another site), slow (every answer takes 5 s).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT2236_MODE", "patched")
TOKEN = "a1b2c3d4e5"
SERVES = MODE in ("vuln", "patched", "slow")

READMES = {
    "different-shipping-and-billing-address-for-woocommerce/readme.txt":
        ("Multiple Shipping And Billing Address For Woocommerce", "1.3", "1.5"),
    "ulisting/README.txt": ("Directory Listings WordPress plugin - uListing", "2.1.6", "2.1.7"),
    # No release of this plugin fixes the flaw: 1.7.7 stands for a later, fixed one.
    "woo-altcoin-payment-gateway/readme.txt":
        ("Bitcoin / AltCoin Payment Gateway for WooCommerce & Multivendor store / shop", "1.7.6", "1.7.7"),
    "church-admin/readme.txt": ("Church Admin", "5.0.18", "5.0.20"),
}


def sleep_for(value):
    m = re.search(r"SELECT SLEEP\((\d+)\)", value)
    if m:
        time.sleep(min(int(m.group(1)), 10))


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode(), keep_blank_values=True))

    def _route(self, form):
        if MODE == "slow":
            time.sleep(5)
        url = urlsplit(self.path)
        path = unquote(url.path)
        query = parse_qs(url.query, keep_blank_values=True)
        arg = lambda n: (form.get(n) or query.get(n) or [""])[0]

        if path.startswith("/wp-content/plugins/"):
            name = path[len("/wp-content/plugins/"):]
            if name in READMES and MODE != "other":
                title, old, new = READMES[name]
                version = new if MODE == "patched" else old
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
            return self._send(404, "Not found")

        if MODE == "other":
            return self._send(200, "<html><title>Another site</title><a href=\"/about/\">About</a></html>")

        if path == "/":
            return self._send(200, '<html><script>var wapg_ajax = {"ajax_url":"\\/wp-admin\\/admin-ajax.php",'
                                   f'"cs_token":"{TOKEN}","action":"_cs_wapg_custom_call"}};</script>'
                                   '<a href="/sermons/">Sermons</a></html>')
        if path == "/sermons/":
            return self._send(200, f'<div class="ca-podcast" id="ca-sermons"><script>var nonce="{TOKEN}";</script></div>')

        if path == "/1/api/ulisting-page-statistics/listing" and SERVES:
            listing = arg("listing_id")
            if MODE == "patched" and not listing.isdigit():
                return self._json(200, {"message": "Invalid listing_id", "statusCode": "400"})
            sleep_for(listing)
            return self._json(200, {"success": True, "data": []})

        if path == "/wp-admin/admin-ajax.php" and SERVES:
            return self._ajax(arg)
        return self._send(404, "Not found")

    def _ajax(self, arg):
        action = arg("action")
        if action == "productscommentsbilling":
            if MODE == "patched":
                return self._send(200, "Busted!")
            value = "4011" if "1337*3" in arg("eid-bil") else ""
            html = ('<div class="dsabafw_modal-content"><form method="post" id="dsabafw_edit_billing_form">'
                    f'<input type="text" name="reference_field" value="{value}"></form></div>')
            return self._json(200, [{"html": html}])
        if action == "_cs_wapg_custom_call":
            if arg("cs_token") != TOKEN:
                return self._json(200, {"status": False, "title": "Invalid token"})
            if MODE == "vuln":
                sleep_for(arg("data[coin_id]"))
            return self._json(200, {"response": False, "msg": "Something Went Wrong! Please try again."})
        if action == "church_admin" and arg("method") == "dropdown":
            if arg("nonce") != TOKEN:
                return self._send(403, "-1")
            first = "2"
            if MODE == "vuln" and "IF(1=1,file_id,-file_id)" in arg("order"):
                first = "1"
            return self._json(200, {"series_detail": "", "file_list": "", "first_sermon": "", "file_id": first})
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
