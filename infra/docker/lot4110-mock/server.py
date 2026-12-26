#!/usr/bin/env python3
"""Mock for the lot 4110 tests: Looker, ServiceNow, Scriptcase, TI WooCommerce Wishlist.

LOT4110_PRODUCT: looker | servicenow | scriptcase | wishlist. LOT4110_MODE: vuln | patched.
LOT4110_VERSION overrides the announced version or build tag.
LOT4110_VARIANT: "other" (another product on the same path), "locked" (servicenow: login page instead of the
statistics), "nowpml" (wishlist: vulnerable release without WPML, nothing waits), "slow" (wishlist: every
POST is slow, whatever it asks).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT4110_PRODUCT", "")
VULN = os.environ.get("LOT4110_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT4110_VARIANT", "")
VERSION = os.environ.get("LOT4110_VERSION", "")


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
        path = urlsplit(self.path).path
        if PRODUCT == "looker" and path == "/versions":
            release = VERSION or ("24.14.18" if VULN else "24.14.37")
            doc = {"looker_release_version": release}
            if VARIANT != "other":
                doc["current_version"] = {"version": "4.0", "full_version": "4.0." + release, "status": "current"}
                doc["supported_versions"] = [doc["current_version"]]
            return self._send(200, json.dumps(doc), "application/json")
        if PRODUCT == "servicenow" and path == "/stats.do":
            if VARIANT == "locked":
                return self._send(200, "<html><title>Log in | ServiceNow</title></html>")
            tag = VERSION or ("glide-vancouver-07-06-2023__patch8-hotfix4-08-01-2024" if VULN
                              else "glide-vancouver-07-06-2023__patch8-hotfix5-09-01-2024")
            return self._send(200, "<html><body>Servlet statistics<br/>Build tag: %s<br/></body></html>" % tag)
        if PRODUCT == "scriptcase" and path == "/scriptcase/devel/iface/login.php":
            version = VERSION or ("9.4.019" if VULN else "9.12.006")
            title = "Another CMS - Login" if VARIANT == "other" else "ScriptCase - Login"
            return self._send(200, "<html><head><title>%s</title></head><body>"
                              "<div class=\"version\">Version %s</div></body></html>" % (title, version))
        if PRODUCT == "wishlist" and path == "/wp-content/plugins/ti-woocommerce-wishlist/readme.txt":
            version = VERSION or ("2.8.2" if VULN or VARIANT == "nowpml" else "2.9.1")
            name = "Premmerce Wishlist" if VARIANT == "other" else "TI WooCommerce Wishlist"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if PRODUCT != "wishlist" or self.path != "/":
            return self._send(404, "Not found")
        form = parse_qs(body)
        if "tinv_wishlist_id" not in form:
            return self._send(200, "<html><body>Home</body></html>")
        if VARIANT == "slow":
            time.sleep(6)
        asked = re.search(r"SLEEP\((\d+)\)", form.get("lang_default", [""])[0])
        # The condition sits in two joins of the query, so the database waits twice.
        if VULN and VARIANT != "nowpml" and asked and form.get("lang", [""])[0] == "\\":
            time.sleep(2 * int(asked.group(1)))
        self._send(200, json.dumps({"status": False, "wishlists_data": {"products": [], "counter": 0}}),
                   "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
