#!/usr/bin/env python3
"""WordPress theme / plugin emulation for CVE-2024-44053, -44060, -44061, -44064 and -45458."""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlparse, unquote

from mocklib import serve

VULN = os.environ.get("LOT5080_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "" (active component), "inactive" (installed only), "other" (another product), "subdir" (under /blog),
# "echo" (catch-all that reflects everything but runs no WordPress component)
MODE = os.environ.get("MOCK_MODE", "")

# product -> (kind, slug, title, affected version, fixed version)
PRODUCTS = {
    "opor": ("theme", "opor-ayam", "Opor Ayam", "1.8", "1.9"),
    "filmix": ("theme", "filmix", "Filmix", "1.1", "1.2"),
    "vat": ("plugin", "eu-vat-for-woocommerce", "EU/UK VAT Manager for WooCommerce", "2.12.14", "3.0.0"),
    "likebtn": ("plugin", "likebtn-like-button", "Like Button Rating \u2665 LikeBtn", "2.6.53", "2.6.54"),
    "spiffy": ("plugin", "spiffy-calendar", "Spiffy Calendar", "5.0.11", "5.0.12"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _calendar(self, query):
        fields = "".join(
            f'<input type="hidden" name="{k}" value="{v if VULN else html.escape(v)}" />'
            for k, v in parse_qsl(query) if k not in ("month", "yr", "grid-list-toggle"))
        return ('<table class="spiffy calendar-table bigcal"><tr class="calendar-heading">'
                '<td class="calendar-date-switcher"><form method="get" action="#">'
                f'{fields}<select name="month"></select></form></td></tr></table>')

    def _page(self, path, url):
        prefix = "/blog" if MODE == "subdir" else ""
        if MODE == "echo":
            raw = unquote(self.path)
            return self._send(200, f"<html><body><div>{raw}</div></body></html>")
        if PRODUCT not in PRODUCTS:
            return self._send(404, "Not found")
        kind, slug, title, affected, fixed = PRODUCTS[PRODUCT]
        version = affected if VULN else fixed
        installed = MODE != "other"
        active = MODE not in ("other", "inactive")

        if kind == "theme":
            if path == f"/wp-content/themes/{slug}/style.css" and installed:
                return self._send(200, f"/*\nTheme Name: {title}\nVersion: {version}\n*/\n", "text/css")
            css = f'<link rel="stylesheet" href="{prefix}/wp-content/themes/{slug}/style.css" />'
            if active and PRODUCT == "opor" and path.startswith("/index.php/") and self.command == "POST":
                # PHP_SELF is the decoded path; WordPress adds a backslash before quotes.
                shown = unquote(prefix + path).replace('"', '\\"')
                if not VULN:
                    shown = html.escape(shown)
                return self._send(404, f'<html>{css}<form action="{shown}" method="post"></form></html>')
            if active and PRODUCT == "filmix" and path == "/":
                term = dict(parse_qsl(url.query)).get("s")
                if term is not None:
                    shown = term if VULN else html.escape(term)
                    return self._send(200, f'<html>{css}<h2>Search Results for "{shown}"</h2></html>')
                return self._send(200, f"<html>{css}</html>")
        else:
            if path == f"/wp-content/plugins/{slug}/readme.txt" and installed:
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n"
                                  f"= {version} =\n", "text/plain")
            if PRODUCT == "spiffy" and active:
                params = dict(parse_qsl(url.query))
                if params.get("rest_route") == "/wp/v2/pages":
                    host = self.headers.get("Host", "localhost")
                    link = f"http://{host}{prefix}/?page_id=4".replace("/", "\\/")
                    rendered = '<td class=\\"calendar-date-switcher\\">'
                    return self._send(200, f'[{{"link":"{link}","content":{{"rendered":"{rendered}"}}}}]',
                                      "application/json")
                if path == "/" and params.get("page_id") == "4":
                    return self._send(200, f"<html>{self._calendar(url.query)}</html>")
        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        self._send(404, "Not found")

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        self._page(path, url)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
