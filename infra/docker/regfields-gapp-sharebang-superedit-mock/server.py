#!/usr/bin/env python3
"""WordPress files of Auto Login After Registration, WP Super Edit, Extendons Registration Fields, gAppointments and
ShareBang.

WP_PRODUCT picks the plugin, WP_VERSION its version. WP_VARIANT: "" the affected plugin; "fixed" a hypothetical later
release (quoted form values); "other" another product under the same folder; "noreadme" only home page assets;
"libs" only bundled libraries on the home page; "noform" no page shows the registration form; "subdir" WordPress
under /blog.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")
VERSION = os.environ.get("WP_VERSION", "")
BASE = "/blog" if VARIANT == "subdir" else ""
ALAR = "auto-login-after-registration"

TITLES = {
    ALAR: "Auto Login After Registration",
    "wp-super-edit": "WP Super Edit",
    "extendons-registration-fields": "WooCommerce Registration Fields - Custom Signup Fields",
    "gAppointments": "gAppointments - Appointment booking addon for Gravity Forms",
    "sharebang": "ShareBang - Ultimate Social Share Buttons",
}
ASSETS = {
    "extendons-registration-fields": "assets/js/registration-fields.js",
    "gAppointments": "assets/js/gappointments.js",
    "sharebang": "assets/css/sharebang.css",
}


def form(first):
    value = f'"{first}"' if VARIANT == "fixed" else first
    return ('<div class="alar-registration-form"><form name="form" id="registration" method="post">'
            f'<input id="com_firstname" name="com_firstname" type="text" class="input" required value={value} >'
            '</form></div>')


def page(body, head=""):
    return f"<!DOCTYPE html><html><head>{head}</head><body>{body}</body></html>"


def home():
    folder = f"/wp-content/plugins/{PRODUCT}/"
    if VARIANT == "other" or PRODUCT not in ASSETS:
        return page("Welcome", '<link rel="stylesheet" href="/wp-content/plugins/another-plugin/style.css?ver=6.8">')
    if VARIANT == "libs":
        return page("Welcome", f'<script src="{folder}assets/js/jquery.magnific-popup.min.js?ver=1.1.0"></script>'
                               f'<link rel="stylesheet" href="{folder}assets/vendor/front.css?ver=1.0.0">')
    # a generic file with an old hard-coded version comes first: it must not decide
    return page("Welcome", f'<script src="{folder}assets/js/script.js?ver=1.0.0"></script>'
                           f'<script src="{folder}{ASSETS[PRODUCT]}?ver={VERSION}"></script>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def has_form(self):
        return PRODUCT == ALAR and VARIANT not in ("other", "noform")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"{BASE}/wp-content/plugins/{PRODUCT}/readme.txt" and VARIANT not in ("noreadme", "libs"):
            title = "Another Plugin" if VARIANT == "other" else TITLES[PRODUCT]
            head, about = title, ""
            if PRODUCT == "wp-super-edit" and VARIANT != "other":
                head, about = "Plugin Name", f"\n{title} gives control of the WordPress visual editor.\n"
            self._send(200, f"=== {head} ===\nContributors: vendor\nStable tag: {VERSION}\n{about}", "text/plain")
        elif url.path == f"{BASE}/" and query.get("rest_route") == ["/wp/v2/pages"]:
            found = []
            if self.has_form():
                link = f"http://{self.headers.get('Host')}{BASE}/?page_id=5"
                found = [{"link": link}]
            self._send(200, json.dumps(found, separators=(",", ":")).replace("/", "\\/"), "application/json")
        elif url.path == f"{BASE}/" and query.get("page_id") == ["5"] and self.has_form():
            self._send(200, page(form("")))
        elif url.path == f"{BASE}/":
            self._send(200, home())
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(), keep_blank_values=True)
        url = urlsplit(self.path)
        if url.path == f"{BASE}/" and parse_qs(url.query).get("page_id") == ["5"] and self.has_form():
            self._send(200, page(form(data.get("com_firstname", [""])[0])))
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
