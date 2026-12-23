#!/usr/bin/env python3
"""WordPress carrying Mobile Builder, Tcard WP, Fundiin and Anton Extensions (2026).

WP_MODE: vuln, noexec (uploads never run PHP), patched, or other (a site with none of the four plugins).
Every route mimics what a WordPress 6.6 install with the real plugins answered.
"""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")
VULN = MODE in ("vuln", "noexec")
NONCE = "4021f66e2e"
FUNDIIN_TOKEN = "4c470d14c3f5e6c456f12f49540dd9d8"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "other":
            self._send(200 if url.path == "/" else 404, "<html><title>Blog</title></html>")
        elif route == "/":
            self._json(200, {"namespaces": ["oembed/1.0", "fundiin/v1", "mobile-builder/v1", "wp/v2"]})
        elif route == "/wp/v2/pages":
            cond = query.get("vendor_id", [""])[0]
            if VULN and cond.endswith("1337=1338"):
                self._json(200, [])
            else:
                self._json(200, [{"id": 10}, {"id": 1}])
        elif route == "/fundiin/v1/get_woo_settings":
            if VULN and self.headers.get("privateCode", "") == FUNDIIN_TOKEN:
                self._json(200, {"code": 1, "message": "Success", "data": {"shop_id": "NOCTIS-SHOP"}})
            else:
                self._json(500, {"code": 500, "message": "Validation Error!", "data": {"status": 500}})
        elif url.path == "/":
            self._send(200, '<html><script>var tcard_front = {"ajaxurl":"\\/wp-admin\\/admin-ajax.php",'
                            '"tcard_contact":"%s"};</script></html>' % NONCE)
        elif url.path == "/wp-content/plugins/4nton-extensions/readme.txt":
            self._send(200, "=== Anton Extensions ===\nContributors: Anthony Carbon\nStable tag: %s\n"
                       % ("1.2.2" if VULN else "1.2.3"), "text/plain")
        elif url.path in FILES:
            # A PHP file planted by croppie: print the product, then delete itself.
            self._send(200, FILES.pop(url.path))
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        field = lambda name: form.get(name, [""])[0]
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not Found")
        elif field("action") == "tcard_contact":
            if field("security") != NONCE:
                self._send(403, "-1")
                return
            sleep = re.search(r"SLEEP\((\d+)\)", field("group_id"))
            if VULN and sleep:
                time.sleep(min(int(sleep.group(1)), 6))
            self._send(500, "There has been a critical error on this website.")
        elif field("action") == "croppie" and VULN and field("attach_id"):
            name = field("file").split("fakepath", 1)[-1]
            php = base64.b64decode(field("base64")).decode("utf-8", "replace")
            product = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", php)
            if name.startswith("../../") and product and MODE == "vuln":
                FILES["/wp-content/uploads/" + name[6:]] = "NOCTIS%dEND" % (
                    int(product.group(1)) * int(product.group(2)))
            self._json(200, {"user_id": None, "post_title": "", "post_attach_id": field("attach_id"),
                             "attach_id": 12, "attach_url": None, "key": None})
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
