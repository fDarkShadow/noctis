#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5197_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE") or ("vuln" if VULN else "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product -> (plugin slug, readme title, vulnerable version, fixed version)
PLUGINS = {
    "aios": ("all-in-one-wp-security-and-firewall", "All-In-One Security (AIOS) \u2013 Security and Firewall", "5.2.5", "5.2.6"),
    "cm": ("co-marquage-service-public", "Co-marquage service-public.fr", "0.5.76", "0.5.77"),
    "frc": ("fat-rat-collect", "\u80d6\u9f20\u91c7\u96c6(Fat Rat Collect)", "2.7.3", "2.7.5"),
    "wl": ("wish-list-for-woocommerce-pro", "Wishlist for WooCommerce: Multi Wishlists Per Customer ", "3.1.2", "3.1.3"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        fixed = MODE == "patched"
        if PRODUCT == "nioland":
            return self.nioland(path, query, fixed)
        slug, title, old, new = PLUGINS[PRODUCT]
        version = new if fixed else old
        if MODE == "older":
            version = "3.0.7"
        readme = f"/wp-content/plugins/{slug}/readme.txt"
        if MODE == "free":
            readme = readme.replace("-pro/", "/")
        if MODE == "other":
            title = "Another Plugin"
        if path == readme:
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Fixes\n", "text/plain")
        if PRODUCT == "wl":
            return self.wishlist(path, query, fixed or MODE == "older")
        return self._send(404, "Not found")

    def wishlist(self, path, query, fixed):
        if query.get("rest_route") == ["/wp/v2/pages"]:
            link = f"http://shop.example{PREFIX}/ma-liste/".replace("/", "\\/")
            return self._send(200, f'[{{"link":"{link}"}}]', "application/json")
        if path != "/ma-liste/":
            return self._send(404, "Not found")
        tab = query.get("wtab", [""])[0]
        shown = tab.replace('"', '\\"')
        if fixed:
            shown = "1"
        if MODE == "noproof":
            shown = html.escape(tab)
        if MODE == "echo":
            # Echoes the whole query, but not inside the plugin's attribute.
            return self._send(200, f"<p>You asked for {tab}</p>")
        return self._send(200, f'<div class="alg-wc-delete-wishlist"><a href="javascript:;" data-page="" data-wishlist_tab_id="{shown}" class="button delete-customized-wishlist">Delete</a></div>')

    def nioland(self, path, query, fixed):
        if path == "/wp-content/themes/nioland/style.css":
            name = "Another Theme" if MODE == "other" else "Nioland"
            version = "1.2.7" if fixed else "1.2.6"
            return self._send(200, f"/*\nTheme Name: {name}\nAuthor: Example\nVersion: {version}\n*/\n", "text/css")
        if path == "/" and "s" in query:
            term = query["s"][0]
            if fixed or MODE == "noproof":
                term = html.escape(term)
            if MODE == "echo":
                # Echoes a term without the tag: not a breakout.
                term = term.replace("<i>", "")
            return self._send(200, f'<input type="search" name="s" value="{term}">')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
