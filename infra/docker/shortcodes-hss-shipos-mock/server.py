#!/usr/bin/env python3
# Mock of five WordPress plugins: Shortcodes Blocks Creator Ultimate (CVE-2024-12167), Ai Image Alt Text Generator
# (CVE-2024-12177), WooCommerce HSS Extension (CVE-2024-12214), Turnkey bbPress (CVE-2024-12221) and Deliver via
# Shipos (CVE-2024-12222). MOCK_PRODUCT picks one, MOCK_MODE: vuln, patched, other (another plugin's readme),
# filtered / inactive (HSS: script without the reflection / no script), noexec (Turnkey bbPress: downloader.php
# refused), echo (every page repeats the query), newer (Shipos 2.2.1), minified (HSS script without spaces),
# lowercase (Alt Text: readme.txt instead of README.txt).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "hss")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
PATCHED = MODE in ("patched", "newer")

# product: (slug, readme file, title, vulnerable version, fixed version)
PLUGINS = {
    "shortcodes": ("ultimate-shortcodes-creator", "readme.txt", "Shortcodes Blocks Creator Ultimate", "2.2.0", "2.2.1"),
    "alttext": ("ai-image-alt-text-generator-for-wp", "README.txt", "Ai Image Alt Text Generator for WP", "1.0.6", "1.0.7"),
    "hss": ("woocommerce-hss-extension-for-streaming-video", "readme.txt",
            "WooCommerce HSS Extension for Streaming Video", "3.31", "3.33"),
    "weaver": ("weaver-for-bbpress", "readme.txt", "Turnkey bbPress by WeaverTheme", "1.6.3", "1.7"),
    "shipos": ("wc-shipos-delivery", "readme.txt", "Deliver via Shipos for WooCommerce", "2.1.7", "2.1.7"),
}
SLUG, README, TITLE, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = "2.2.1" if MODE == "newer" else FIXED_VERSION if PATCHED else VULN_VERSION
BASE = "/wp-content/plugins/" + SLUG + "/"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n"
    tag = "4.3" if PRODUCT == "shortcodes" else VERSION
    return f"=== {TITLE} ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {VERSION} =\n* change\n"


def front(query):
    script = ""
    if PRODUCT == "hss" and MODE not in ("inactive", "other"):
        value = query.get("videolink", [""])[0]
        if PATCHED or MODE == "filtered":
            value = ""
        script = ("<script>var data = {action: 'get_download_links', purchase_id: event.target.id,\n"
                  f"videolink: '{value}'\n}};</script>")
    if MODE == "minified":
        script = script.replace(": '", ":'")
    theme = "" if MODE == "other" else "<link href='/wp-content/themes/t/style.css'>"
    return f"<!DOCTYPE html><html><head>{theme}</head><body>Home{script}</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>" + unquote(url.query) + "</body></html>")
        if PREFIX and not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        if path == BASE + ("readme.txt" if MODE == "lowercase" else README):
            return self._send(200, readme(), "text/plain")
        if path == "/":
            return self._send(200, front(query))
        if PRODUCT == "shipos" and path == BASE + "assets/icon-128x128.png" and PATCHED:
            return self._send(200, b"\x89PNG\r\n\x1a\n", "image/png")
        if PRODUCT == "weaver" and path == BASE + "includes/downloader.php" and MODE != "other":
            if MODE == "noexec":
                return self._send(403, "Forbidden")
            tail = "admin panel. You will need to reload the admin panel." if PATCHED else \
                "admin panel.:" + query.get("_wpnonce", [""])[0]
            return self._send(500, '<html><body id="error-page"><div class="wp-die-message">Sorry - download must be '
                                   f"initiated from {tail}</div></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
