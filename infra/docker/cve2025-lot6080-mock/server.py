#!/usr/bin/env python3
# Mock of five WordPress plugins (lot 6080): their readme files, the Narnoo Operator page viewer the REDIRECTION PLUS options view and
# a page carrying the LocalGrid city directory (MOCK_PRODUCT selects one plugin).
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# slug: (readme of the affected release, readme of a later hypothetical release)
PRODUCTS = {
    "localgrid": ("=== LocalGrid ===\nStable tag: 1.0.1\n", "=== LocalGrid ===\nStable tag: 1.0.2\n"),
    "fp-rss-category-excluder": (
        "=== FP RSS Category Excluder ===\nStable tag: 1.0.0\n",
        "=== FP RSS Category Excluder ===\nStable tag: 1.0.1\n",
    ),
    "narnoo-shortcodes": (
        "=== Narnoo Operator ===\r\nStable tag: 1.0.0\r\n",
        "=== Narnoo Operator ===\r\nStable tag: 2.0.1\r\n",
    ),
    "redirection-plus": (
        "=== 301 SEO REDIRECTION | COUNTRY BASED REDIRECTION [ REDIRECTION PLUS ] ===\nStable tag: trunk\n",
        "=== 301 SEO REDIRECTION | COUNTRY BASED REDIRECTION [ REDIRECTION PLUS ] ===\nStable tag: 2.0.1\n",
    ),
    "preloader-quotes": (
        "=== Preloader Quotes ===\nStable tag: 1.0.0\n",
        "=== Preloader Quotes ===\nStable tag: 1.0.1\n",
    ),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "localgrid")
VARIANT = os.environ.get("MOCK_VARIANT", "")
AFFECTED, LATER = PRODUCTS[SLUG]
BASE = f"/wp-content/plugins/{SLUG}"
OPTIONS = "/wp-content/plugins/redirection-plus/checker-options-page-view.php"
VIEWER = f"{BASE}/libs/narnoo_flip_book/pages/content.php"
FIXED = MODE != "vuln" or VARIANT == "handpatched"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>Welcome {unquote(self.path)}</body></html>", "text/html")
        if VARIANT == "echo":
            # echoes every parameter raw, but is not the plugin
            return self._send(200, f'<h2>{unquote(url.query)}</h2> data-background-image="{unquote(url.query)}', "text/html")
        live = VARIANT not in ("other", "blocked")
        if SLUG == "narnoo-shortcodes" and url.path == VIEWER and live:
            values = [v[0] for v in query.values()]
            if not values:
                return self._send(200, "no", "text/html; charset=UTF-8")
            if FIXED:
                values = [html.escape(v) for v in values]
            pages = "".join(f'<div data-background-image="{v}">\n' for v in values)
            return self._send(
                200, f'<section id="fb5-deeplinking"></section>\n{pages}', "text/html; charset=UTF-8"
            )
        if SLUG == "redirection-plus" and url.path == OPTIONS and live:
            tab = query.get("rpp_tab", [""])[0]
            if FIXED:
                tab = html.escape(tab)
            # the real script dies on its first WordPress call, after printing the value
            return self._send(
                500, f'<input type="hidden" id="rpp_global_url_tab" value="{tab}" />', "text/html; charset=UTF-8"
            )
        if SLUG == "localgrid" and live:
            host = self.headers.get("Host", "127.0.0.1")
            if query.get("rest_route") == ["/wp/v2/pages"]:
                content = f'<table id="allcitytable"><a href="http://{host}/city/?action=allcategory&location=Austin,PA">A</a></table>'
                page = {"link": f"http://{host}/city/", "content": {"rendered": content + " \U0001F389"}}
                return self._send(200, json.dumps([page]).replace("/", "\\/"), "application/json")
            if url.path == "/city/" and query.get("action") == ["allcategory"]:
                location = query.get("location", [""])[0]
                if FIXED:
                    location = html.escape(location)
                attr = ' id="h"' if VARIANT == "decorated" else ""
                return self._send(
                    200,
                    f'<link href="{BASE}/style/style.css"><h2{attr}>{location}</h2><br/>',
                    "text/html; charset=UTF-8",
                )
        if url.path != f"{BASE}/readme.txt":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        self._send(200, AFFECTED if MODE == "vuln" else LATER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
