#!/usr/bin/env python3
"""OpenMage mock (CVE-2026-128046). MOCK_MODE: vuln (.phar accepted), patched (refused),
nofile (product without a file option), other (not a shop)."""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")))

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    carts = {}

    def _html(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _sid(self):
        m = re.search(r"om_frontend=([a-f0-9]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else ""

    def do_GET(self):
        if MODE == "other":
            return self._html(200, "<html><a href=\"/about.html\">About</a></html>")
        path = self.path.split("?")[0]
        if path == "/":
            return self._html(200, "<html><a href=\"/engraved-mug.html\">Engraved Mug</a></html>")
        if path == "/engraved-mug.html":
            field = "text" if MODE == "nofile" else "file"
            page = ('<html><form action="http://shop.example/checkout/cart/add/uenc/aHR0/product/7/" id="product_addtocart_form">'
                    '<input name="form_key" type="hidden" value="k3yK3y0123456789" /><input type="hidden" name="product" value="7" />'
                    '<input type="%s" name="options_3_file" class="product-custom-option" /></form></html>' % field)
            return self._html(200, page, [("Set-Cookie", "om_frontend=0a1b2c3d4e5f; path=/; HttpOnly")])
        if path == "/checkout/cart/":
            names = self.carts.get(self._sid(), [])
            items = "".join('<a href="/sales/download/downloadCustomOption/id/1/key/ab/">%s</a>' % n for n in names)
            return self._html(200, "<html><title>Shopping Cart</title>%s</html>" % items)
        self._html(404, "<html>Not found</html>")

    def do_POST(self):
        body = self._body()
        sid = self._sid()
        if MODE in ("other", "nofile") or not self.path.startswith("/checkout/cart/add/") or not sid or "k3yK3y0123456789" not in body:
            return self._html(404, "Not found")
        m = re.search(r'name="options_3_file"; filename="([^"]+)"', body)
        if not m or (MODE == "patched" and m.group(1).endswith((".phar", ".php"))):
            return self._html(302, "", [("Location", "/engraved-mug.html")])
        self.carts.setdefault(sid, []).append(m.group(1))
        self._html(302, "", [("Location", "/checkout/cart/")])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
