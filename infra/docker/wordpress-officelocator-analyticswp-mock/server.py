#!/usr/bin/env python3
"""WordPress mock for CVE-2025-32636, 32643, 32665, 39386 and 39389 (one plugin per container, WPL_PRODUCT).

WPL_MODE: vuln | patched | other (another plugin's readme under the same path).
WPL_VERSION overrides the announced release. Office Locator only, WPL_NONCE: front | rest (nonce only in the REST
rendering of the page) | none (no search form anywhere)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPL_MODE", "patched")
PRODUCT = os.environ.get("WPL_PRODUCT", "office-locator")
NONCE_AT = os.environ.get("WPL_NONCE", "front")
NONCE = "5b42006a61"
PAYLOAD = "0 UNION SELECT CONCAT(CHAR(110,111,99,116,105,115),1337*3),0"

# name, readme file, affected release, later release
PRODUCTS = {
    "local-magic": ("Local Magic", "readme.txt", "2.9.0", "2.9.1"),
    "gym-management": ("WPGYM - Wordpress Gym Management System", "readme.txt", "65.0", "66.0"),
    "office-locator": ("Office Locator", "README.txt", "1.3.0", "1.3.1"),
    "hospital-management": ("Hospital Management System", "readme.txt", "47.0", "48.0"),
    "analyticswp": ("AnalyticsWP", "readme.txt", "2.1.2", "2.1.5"),
}
NAME, README, OLD, NEW = PRODUCTS[PRODUCT]
VERSION = os.environ.get("WPL_VERSION") or (NEW if MODE == "patched" else OLD)
FORM = '<form><input type="hidden" id="olcType" name="olcType" value="%s" /></form>' % NONCE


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        locator = PRODUCT == "office-locator" and MODE != "other"
        if url.path == "/wp-content/plugins/%s/%s" % (PRODUCT, README):
            name = "Some Other Plugin" if MODE == "other" else NAME
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, VERSION), "text/plain")
        elif url.path == "/" and "rest_route" in query:
            route = query["rest_route"][0]
            found = locator and NONCE_AT != "none" and route == "/wp/v2/pages"
            pages = [{"content": {"rendered": FORM}}] if found else []
            self._send(200, json.dumps(pages), "application/json")
        elif url.path == "/":
            form = FORM if locator and NONCE_AT == "front" else ""
            self._send(200, "<html><body>Welcome %s</body></html>" % form)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))

        def one(key):
            return form.get(key, [""])[0]

        if (urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or PRODUCT != "office-locator"
                or MODE == "other" or one("action") != "get_office_locator_stores"):
            self._send(400, "0")
        elif MODE == "vuln" and one("olcType") == NONCE and one("olc_radius") == PAYLOAD:
            self._send(200, json.dumps([{"office_id": "noctis4011", "office_title": ""}], separators=(",", ":")),
                       "application/json")
        else:
            self._send(200, "[]", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
