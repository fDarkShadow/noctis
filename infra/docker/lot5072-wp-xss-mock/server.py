#!/usr/bin/env python3
"""WordPress emulation for the lot 5072 tests (2024 reflected XSS CVEs)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("LOT5072_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# product -> (slug, readme title, vulnerable stable tag, patched stable tag)
PRODUCTS = {
    "pgm": ("ajax-filter-posts", "Post Grid Master - Custom Post Types", "3.4.8", "3.4.9"),
    "pp": ("parcelpanel", "ParcelPanel (Free to install) - Shipment Tracking", "4.3.2", "4.3.3"),
    "mvx": ("dc-woocommerce-multi-vendor", "MultiVendorX - The Ultimate WooCommerce Multivendor Marketplace Solution", "4.1.17", "4.2.0"),
    "kodex": ("kodex-posts-likes", "Kodex Posts likes", "2.5.0", "2.5.1"),
    "fm": ("form-maker", "Form Maker by 10Web - Mobile-Friendly Drag & Drop Contact Form Builder", "1.15.26", "1.15.27"),
}


def addslashes(value):
    """What WordPress does to request values before plugins read them."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, body):
        self._send(200, f"<html><body>{body}</body></html>", "text/html; charset=UTF-8")

    def _path(self):
        url = urlparse(self.path)
        path = url.path
        if MODE == "subdir":
            path = path[len("/blog"):] if path.startswith("/blog/") else None
        return path, {k: v[0] for k, v in parse_qs(url.query).items()}

    def _active(self):
        """Whether the mock runs the flaw ("version": escaped page, vulnerable readme)."""
        return VULN and MODE not in ("version", "other")

    def do_GET(self):
        path, q = self._path()
        if PRODUCT not in PRODUCTS or path is None:
            return self._send(404, "Not found")
        slug, title, vuln_tag, fixed_tag = PRODUCTS[PRODUCT]
        tag = vuln_tag if VULN else fixed_tag
        if MODE == "echo":
            # A catch-all page that reflects the query but runs no plugin.
            return self._page(" ".join(q.values()))
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            if MODE == "other":
                return self._send(200, f"=== Another Plugin ===\nStable tag: {vuln_tag}\n")
            return self._send(200, f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {tag} =\n")
        if MODE == "other":
            return self._send(404, "Not found")
        if PRODUCT == "pp" and path == "/":
            product = q.get("pp_product", "")
            if not self._active():
                product = product if product.isdigit() else ""
            if q.get("utm_source") == "parcelpanel" and q.get("utm_campaign") and product:
                return self._page(f"<script>setProStorageID({product}, '-{q['utm_campaign']}');</script>")
            return self._page("home")
        if PRODUCT == "mvx":
            base = "/blog" if MODE == "subdir" else ""
            if path == "/wp-json/wp/v2/pages":
                link = f"http://127.0.0.1{base}/market/"
                return self._send(200, json.dumps([{"link": link, "content": {"rendered": "name=\"vendor_postcode_list\""}}],
                                                  separators=(",", ":")).replace("/", "\\/"), "application/json")
            if path == "/market/":
                value = addslashes(q.get("vendor_postcode_list", ""))
                if not self._active():
                    value = html.escape(value)
                return self._page(f'<input class="vendors_sort_shipping_fields" type="text" name="vendor_postcode_list" value="{value}">')
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode(errors="replace")).items()}
        path, q = self._path()
        if PRODUCT not in PRODUCTS or path is None:
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._page(" ".join(form.values()))
        if (PRODUCT == "kodex" and MODE != "other" and path == "/wp-admin/admin-ajax.php"
                and form.get("action") == "kodex_posts_likes_ajax"):
            post_id = addslashes(form.get("post_id", ""))
            if not self._active():
                post_id = html.escape(post_id)
            return self._send(200, f'<button type="button" class="kodex_button kodex_like_button" data-id="{post_id}" data-action="like">',
                              "text/html; charset=UTF-8")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
