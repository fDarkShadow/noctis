#!/usr/bin/env python3
"""WordPress mock for the lot 6483 tests (CVE-2025-24633/24662/24705/24747/24748). It writes nothing."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6483_MODE", "patched") == "vuln"
# "", "other" (other products), "catchall", "noprotected", "libs", "nolist"
VARIANT = os.environ.get("LOT6483_VARIANT", "")
BASE = os.environ.get("LOT6483_BASE", "")


def readme(title, stable):
    return f"=== {title} ===\nContributors: mock\nStable tag: {stable}\n\n== Description ==\nmock\n"


def style(name, author, version):
    return f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\n*/\n"


def files():
    other = VARIANT == "other"
    return {
        "/wp-content/plugins/build-private-store-for-woocommerce/readme.txt": readme(
            "Another Plugin" if other else "Build Private Store For WooCommerce", "1.0" if VULN else "1.1"),
        "/wp-content/plugins/woo-quick-view/readme.txt": readme(
            "Another Plugin" if other else "WooCommerce Quick View", "1.1.1" if VULN else "1.1.3"),
        "/wp-content/themes/houzez/style.css": style(
            "Houzez Child" if other else "Houzez", "Favethemes", "3.4.0" if VULN else "3.4.2"),
        "/wp-content/themes/Avada/style.css": style(
            "Another Theme" if other else "Avada", "ThemeFusion", "7.11.10" if VULN else "7.11.11"),
    }


def learndash_page():
    if VARIANT == "other":
        src = "/wp-content/plugins/other-lms/assets/js/learndash.js?ver=4.20.0"
    elif VARIANT == "libs":
        src = "/wp-content/plugins/sfwd-lms/assets/vendor-libs/select2/select2.min.js?ver=4.0.13"
    else:
        ver = "4.20.0.1" if VULN else "4.20.0.3"
        src = f"/wp-content/plugins/sfwd-lms/themes/ld30/assets/js/learndash.js?ver={ver}"
        if not VULN:
            # a patched page where one asset keeps an older version of its own
            src = f'/wp-content/plugins/sfwd-lms/assets/css/sfwd_front.css?ver=1.0.0"></script><script src="{BASE}{src}'
    return f'<html><head><script src="{BASE}{src}"></script></head><body>Courses</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        path = url.path
        if BASE:
            if not path.startswith(BASE + "/"):
                return None, {}
            path = path[len(BASE):]
        return path, parse_qs(url.query, keep_blank_values=True)

    def do_GET(self):
        path, query = self._route()
        if path is None:
            return self._send(404, "Not found")
        if VARIANT == "catchall":
            return self._send(200, '[[1,"x"],[2,"y"]]')
        if path == "/wp-admin/admin-ajax.php":
            if query.get("action") != ["wg_pages_ajax"] or VARIANT in ("other", "nolist"):
                return self._send(400, "0")
            if VULN:
                return self._send(200, '[[7,"Cart"],[8,"Checkout"],[2,"Sample \\u00e9 Page"]]', "text/html")
            return self._send(200, "Security check failed. Nonce is invalid.", "text/html")
        if path == "/" and query.get("rest_route") == ["/wp/v2/product"]:
            protected = "false" if VARIANT == "noprotected" else "true"
            return self._send(200, '[{"id":12,"content":{"protected":' + protected +
                              '}},{"id":11,"content":{"protected":false}}]', "application/json")
        if path in files():
            return self._send(200, files()[path])
        if path in ("/", "/courses/"):
            return self._send(200, learndash_page(), "text/html")
        return self._send(404, "Not found")

    do_HEAD = do_GET

    def do_POST(self):
        path, _ = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if VARIANT == "catchall":
            return self._send(200, '<div class="wcqv_next_data">ok</div>', "text/html")
        if path != "/wp-admin/admin-ajax.php" or data.get("action") != ["wcqv_get_product"] or VARIANT == "other":
            return self._send(400, "0")
        product = data.get("product_id", [""])[0]
        if product != "12":
            return self._send(200, "0")
        if not VULN:
            return self._send(200, "This product is password-protected.", "text/html")
        return self._send(200, '<div class="product">\n<div id="product-12" class="product post-12 type-product '
                          'status-publish post-password-required first instock" ></div>\n</div>\n'
                          '<div class ="wcqv_next_data" data-wcqv-next-id = ""></div>', "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
