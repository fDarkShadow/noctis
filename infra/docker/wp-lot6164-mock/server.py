#!/usr/bin/env python3
# Mock of five WordPress plugins (lot 6164): their readme files, the keyword decoding script of
# Search engine keywords highlighter and the gallery page of WordPress Galleria.
# MOCK_PRODUCT selects one plugin, MOCK_VARIANT a special case.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# slug: (readme of the affected release, readme of a later hypothetical release)
PRODUCTS = {
    "wp-galleria": (
        "=== WordPress Galleria ===\nContributors: sushkov\nStable tag: 1.4\n",
        "=== WordPress Galleria ===\nContributors: sushkov\nStable tag: 1.5\n",
    ),
    "keywords-highlight-tool": (
        "=== Search engine keywords highlighter  ===\nStable tag: 0.1.3\n",
        "=== Search engine keywords highlighter  ===\nStable tag: 0.1.4\n",
    ),
    "pages-order": (
        "=== Pages Order ===\n\nStable tag: trunk\n\n== Changelog ==\n\n= 1.1.3 = \n* NEW: Update of the core\n\n= 1.1.2 = \n",
        "=== Pages Order ===\n\nStable tag: trunk\n\n== Changelog ==\n\n= 1.1.4 = \n* Escaping\n\n= 1.1.3 = \n",
    ),
    "wpcleaner": (
        "=== WP Cleaner ===\r\n\r\nStable tag: 1.1.5\r\n",
        "=== WP Cleaner ===\r\n\r\nStable tag: 1.1.6\r\n",
    ),
    "delete-post-revision": (
        "=== Delete Post Revision ===\nStable tag: trunk\n\n== Changelog == \n\n**Version 1.1**\n\n* Update Readme File.\n\n**Version 1.0.8 to 1.0.9**\n",
        "=== Delete Post Revision ===\nStable tag: trunk\n\n== Changelog == \n\n**Version 1.2**\n\n* Escaping.\n\n**Version 1.1**\n",
    ),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "wpcleaner")
VARIANT = os.environ.get("MOCK_VARIANT", "")
AFFECTED, LATER = PRODUCTS[SLUG]
PREFIX = os.environ.get("MOCK_PREFIX", "")
BASE = f"{PREFIX}/wp-content/plugins/{SLUG}"
ESCAPES = MODE != "vuln" or VARIANT == "handpatched"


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

    def _page(self, code, body):
        self._send(code, body, "text/html; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            link = "<link href='/wp-content/plugins/wp-galleria/x.css'>" if SLUG == "wp-galleria" else ""
            return self._page(200, f"<html><head>{link}</head><body>Welcome {unquote(self.path)}</body></html>")
        if SLUG == "keywords-highlight-tool" and url.path == f"{BASE}/decode_keywords.php" and VARIANT not in ("blocked", "other"):
            values = query.get("k[]", [])
            if ESCAPES:
                values = [html.escape(v) for v in values]
            return self._page(200, ":__blue__:".join(values))
        if SLUG == "wp-galleria" and self._gallery(url, query):
            return None
        if url.path != f"{BASE}/readme.txt":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        self._send(200, AFFECTED if MODE == "vuln" else LATER)

    def _gallery(self, url, query):
        # "noshortcode": no page holds [GALLERIA]; "frontpage": the home page holds it, and fails
        page = f"{PREFIX}/photos/"
        head = f"<html><head><link rel='stylesheet' href='{BASE}/css/wp-galleria.css?ver=1.1'></head><body>"
        if VARIANT == "other":
            head = "<html><head></head><body>"
        if url.path == f"{BASE}/css/wp-galleria.css" and VARIANT != "other":
            self._send(200, "#wp-galleria li.galleria-photo {list-style: none;}\n", "text/css")
            return True
        if "rest_route" in query and url.path == f"{PREFIX}/":
            links = []
            if VARIANT not in ("noshortcode", "frontpage", "other") and query["rest_route"][0] == "/wp/v2/pages":
                links.append('{"link":"http:\\/\\/wp.example' + page.replace("/", "\\/") + '"}')
            self._send(200, "[" + ",".join(links) + "]", "application/json")
            return True
        holds = url.path == page and VARIANT != "noshortcode"
        if VARIANT == "frontpage":
            holds = url.path == f"{PREFIX}/"
        if holds and "galleria" in query:
            value = query["galleria"][0]
            if ESCAPES:
                value = html.escape(value)
            link = f"http://wp.example{url.path}?galleria={value}"
            # PHP 8 fails on the missing folder after the breadcrumb was printed
            self._page(500, f'<h3><a href="http://wp.example{url.path}">Index</a> / <a href="{link}">{value}</a></h3>' + head)
            return True
        if VARIANT == "frontpage" and holds:
            # without the parameter the real front page dies on PHP 8 before any asset is printed
            self._page(500, "")
            return True
        if url.path in (f"{PREFIX}/", page):
            self._page(200, head + "<p>Welcome</p></body></html>")
            return True
        return False


if __name__ == "__main__":
    serve(Handler, HTTPServer)
