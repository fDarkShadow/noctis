#!/usr/bin/env python3
"""Mock for five WordPress plugin feeds. PRODUCT picks the plugin, LAB_MODE is vuln, patched or other.
Variants: ROLE_FORM=off (registration closed), NO_PRODUCT=1, COOKIE_ECHO=off (cookie stripped by a proxy),
INACTIVE=1 (plugin files present but the plugin is not active)."""
import os
import re
from base64 import b64decode
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "talkback")
MODE = os.environ.get("LAB_MODE", "patched")
VULN = MODE == "vuln"
PLUGINS = "/wp-content/plugins/"

READMES = {
    "dropdown": ("user-drop-down-roles-in-registration",
                 "=== Adding drop down roles in registration ===\nStable tag: 2.3.6\n"),
    "recently": ("recently-viewed-most-viewed-and-sold-products-for-woocommerce",
                 "=== Recently - Viewed, Most Viewed and Sold Products for WooCommerce ===\nStable tag: %s\n"),
    "foter": ("free-stock-photos-foter",
              "=== Plugin Name ===\nContributors: foter\nStable tag: trunk\n\n== Changelog ==\n\n= %s =\n* Small bug fixes.\n"),
    "bbr": ("better-bp-registration", "=== BuddyPress Better Registration ===\nStable tag: trunk\n"),
}
VERSIONS = {"recently": ("1.2", "1.3"), "foter": ("1.5.4", "1.6")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        slug, text = READMES.get(PRODUCT, ("", ""))
        if MODE == "other" or not slug or urlsplit(self.path).path != PLUGINS + slug + "/readme.txt":
            return False
        if "%s" in text:
            text = text % VERSIONS[PRODUCT][0 if VULN else 1]
        self._send(200, text, "text/plain")
        return True

    def do_GET(self):
        url = urlsplit(self.path)
        if self._readme():
            return
        if PRODUCT == "dropdown" and url.path == "/wp-login.php" and MODE != "other":
            if os.environ.get("ROLE_FORM") == "off":
                return self._send(302, "", headers=[("Location", "/wp-login.php?registration=disabled")]) \
                    if "action=register" in url.query else self._send(200, "<form id=\"loginform\"></form>")
            field = "" if os.environ.get("INACTIVE") == "1" else '<select name="role" class="input"></select>'
            return self._send(200, '<form id="registerform">' + field + '</form>')
        if PRODUCT == "recently" and MODE != "other":
            if "sitemap=posts" in url.query:
                if os.environ.get("NO_PRODUCT") == "1":
                    return self._send(404, "Not found")
                return self._send(200, "<urlset><url><loc>http://shop.test/?product=widget</loc></url></urlset>",
                                  "application/xml")
            if url.query == "product=widget":
                return self._product()
        self._send(404, "Not found")

    def _product(self):
        match = re.search(r"recently_viewed_products=([^;\s]+)", self.headers.get("Cookie", ""))
        value = unquote(match.group(1)) if match else ""
        if os.environ.get("INACTIVE") == "1":
            return self._send(200, "<h1>Widget</h1>")
        trace = '<div id="recently-viewed-products-for-woocommerce-modal"></div>'
        if not VULN:  # a release that reads the cookie as JSON: serialized input is ignored
            return self._send(200, "<h1>Widget</h1>" + trace,
                              headers=[("Set-Cookie", "recently_viewed_products=%5B4%5D; path=/")])
        if value.startswith("O:"):
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        headers = []
        item = re.fullmatch(r'a:1:\{i:0;s:\d+:"(\w+)";\}', value)
        if item and os.environ.get("COOKIE_ECHO") != "off":
            marker = item.group(1)
            out = "a%%3A2%%3A%%7Bi%%3A0%%3Bs%%3A%d%%3A%%22%s%%22%%3Bi%%3A1%%3Bi%%3A4%%3B%%7D" % (len(marker), marker)
            headers = [("Set-Cookie", "recently_viewed_products=" + out + "; path=/"),
                       ("Set-Cookie", "session=1; path=/")]
        self._send(200, "<h1>Widget</h1>" + trace, headers=headers)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        path = urlsplit(self.path).path
        if (PRODUCT == "talkback" and MODE != "other"
                and path == PLUGINS + "talkback-secure-linkback-protocol/talkbackRequest.php"):
            if not VULN:  # the script no longer deserializes anything
                return self._send(200, "Unknown action.")
            value = b64decode(form.get("postInfoStr", "")).decode("latin-1")
            if value.startswith('O:8:"stdClass"'):
                return self._send(500, "")
            return self._send(200, "Can't unserialize ")
        if PRODUCT == "bbr" and MODE != "other" and path == "/wp-admin/admin-ajax.php":
            if VULN and form.get("action") == "sbsr_login_user" and form.get("userID") == "0":
                return self._send(200, "")
            return self._send(400, "0")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
