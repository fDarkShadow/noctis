#!/usr/bin/env python3
"""WordPress pages for the version and injection checks of one plugin set.

WP_PRODUCT picks the plugin, WP_MODE is vuln / patched / other (another site without the plugin),
WP_VERSION overrides the announced version and WP_FORM=off removes the affiliate registration page.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "wp-compress")
MODE = os.environ.get("WP_MODE", "patched")
FORM = os.environ.get("WP_FORM", "on") == "on"
NONCE = "f7652be6a5"

# product: (plugin folder, readme title, vulnerable version, patched version)
PLUGINS = {
    "wp-compress": ("wp-compress-image-optimizer", "WP Compress - Instant Performance & Speed Optimization", "7.10.09", "7.20.01"),
    "google-maps-easy": ("google-maps-easy", "Easy Google Maps by Supsystic", "1.14.0", "1.14.2"),
    "youzify": ("youzify", "Youzify - BuddyPress Community", "1.3.7", "1.3.8"),
    "affiliates-manager": ("affiliates-manager", "Affiliates Manager", "2.9.50", "2.9.54"),
    "jet-appointments": ("jet-appointments-booking", "", "2.5.2", "2.5.2.1"),
}
SLUG, TITLE, VULN, FIXED = PLUGINS[PRODUCT]
VERSION = os.environ.get("WP_VERSION") or (VULN if MODE == "vuln" else FIXED)
BASE = f"/wp-content/plugins/{SLUG}"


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

    def _form(self):
        return (
            '<html><body><form action="" method="post" id="mainForm">'
            f'<input type="hidden" id="_wpnonce" name="_wpnonce" value="{NONCE}" />'
            '<input type="hidden" name="_wp_http_referer" value="/affiliate-register/" />'
            '<input type="text" id="_email" name="_email" value="" />'
            '<input type="hidden" name="wpam_reg_submit" value="1" /></form></body></html>'
        )

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html><body>A site about gardening.</body></html>")
        if TITLE and path == f"{BASE}/readme.txt":
            tag = os.environ.get("WP_STABLE_TAG")
            log = f"\n== Changelog ==\n\n= {VERSION} =\n* Fixes\n\n= 1.0.0 =\n* First release\n" if tag else ""
            return self._send(200, f"=== {TITLE} ===\nContributors: vendor\nStable tag: {tag or VERSION}\n{log}", "text/plain")
        if PRODUCT == "affiliates-manager" and FORM and path == "/affiliate-register/":
            return self._send(200, self._form())
        if PRODUCT == "jet-appointments" and path == "/":
            return self._send(200, (
                f"<html><head><link rel='stylesheet' href='{BASE}/assets/css/public/jet-appointments-booking.css?ver={VERSION}'>"
                f"<script src='{BASE}/assets/lib/flatpickr/flatpickr.js?ver=4.6.9'></script>"
                f"<script src='{BASE}/assets/js/public/appointments-init.js?ver={VERSION}'></script></head></html>"
            ))
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if PRODUCT != "affiliates-manager" or not FORM or MODE == "other":
            return self._send(404, "Not found")
        if form.get("_wpnonce", [""])[0] != NONCE:
            return self._send(200, "Error! Nonce Security Check Failed!")
        operator = form.get("_email[0]", [""])[0]
        match = re.search(r"SLEEP\((\d{1,2})\)", operator)
        # The vulnerable release runs the operator twice (blocked and in-use checks).
        if MODE == "vuln" and match:
            time.sleep(min(2 * int(match.group(1)), 12))
        return self._send(500, "<p>There has been a critical error on this website.</p>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
