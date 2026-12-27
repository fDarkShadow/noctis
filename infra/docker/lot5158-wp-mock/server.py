#!/usr/bin/env python3
"""WordPress stand-in for the Geo Controller, FOX Currency Switcher, The Post Grid and Charitable feeds.

MOCK_PRODUCT: geo | fox | postgrid | charitable
MOCK_MODE: vuln | patched | blocked (action or REST filtered, readme served) | inactive (plugin files only)
           | other (no plugin) | catchall (same page for every request)
MOCK_PREFIX: WordPress sub-directory.
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "geo")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PLUGINS = {
    "geo": ("cf-geoplugin", "readme.txt", "Geo Controller", "8.6.9", "8.7.0"),
    "fox": ("woocommerce-currency-switcher", "readme.txt",
            "FOX - Currency Switcher Professional for WooCommerce", "1.4.1.8", "1.5.9"),
    "postgrid": ("the-post-grid", "README.txt",
                 "The Post Grid – Shortcode, Gutenberg Blocks and Elementor Addon", "7.7.4", "7.7.5"),
    "charitable": ("charitable", "readme.txt",
                   "Donation Forms by Charitable - Donations Plugin", "1.8.1.7", "1.8.1.8"),
}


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

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json; charset=UTF-8")

    def _route(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return None, None
        return url.path[len(PREFIX):], parse_qs(url.query)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        path, query = self._route()
        if path is None:
            return self._send(404, "Not found")
        slug, readme, title, old, new = PLUGINS[PRODUCT]
        if MODE != "other" and path == f"/wp-content/plugins/{slug}/{readme}":
            version = old if MODE in ("vuln", "blocked", "inactive") else new
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain; charset=UTF-8")
        rest = query.get("rest_route", [""])[0] or (path[len("/wp-json"):] if path.startswith("/wp-json/") else "")
        if rest:
            return self._rest(rest)
        self._send(404, "Not found")

    def _rest(self, route):
        if MODE == "blocked":
            return self._json(401, {"code": "rest_not_logged_in", "message": "You are not currently logged in."})
        if PRODUCT != "postgrid" or MODE in ("other", "inactive") or route != "/rttpg/v1/image-size":
            return self._json(404, {"code": "rest_no_route", "message": "No route was found."})
        if MODE != "vuln":
            return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                                    "data": {"status": 401}})
        self._json(200, [{"value": "full", "label": "Full"}, {"value": "thumbnail", "label": "Thumbnail"}])

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        path, _ = self._route()
        if path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        action = form.get("action")
        if MODE in ("vuln", "patched") and PRODUCT == "geo" and action == "cf_geoplugin_shortcode_cache":
            return self._geo(form)
        if MODE in ("vuln", "patched") and PRODUCT == "fox" and action == "woocs_rates_current_currency":
            return self._fox(form)
        self._send(400, "0")

    def _caption(self, text):
        return f'<figure style="width: 300px" class="wp-caption alignnone"><figcaption class="wp-caption-text">{text}</figcaption></figure>'

    def _geo(self, form):
        if MODE != "vuln":
            return self._json(400, {"success": False, "data": "false"})
        try:
            ser = unquote(base64.b64decode(form.get("options", "")).decode())
        except ValueError:
            ser = ""
        caption = re.search(r's:7:"caption";s:\d+:"(\w+)";', ser)
        if form.get("shortcode") == "caption" and caption and form.get("default"):
            return self._send(200, self._caption(caption.group(1)))
        self._send(200, "")

    def _fox(self, form):
        table = '<div class="woocs_rates_shortcode"></div>'
        # the second shortcode runs only when "]" survives in the exclude value
        caption = re.search(r"\]\[caption width=300 caption=(\w+)\]x\[/caption\]", form.get("exclude", ""))
        if MODE == "vuln" and caption:
            table += self._caption(caption.group(1))
        self._send(200, table)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
