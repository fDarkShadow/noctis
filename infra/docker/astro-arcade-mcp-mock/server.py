#!/usr/bin/env python3
"""Mock for lot 6317: Astro, Arcade MCP, GiveWP, EverShop and the Konte theme.

L6317_PRODUCT: astro | arcade | give | evershop | konte
L6317_VARIANT: vuln | patched (set by the Dockerfile)
L6317_MODE:    "" | subdir (WordPress under /blog) | other (another product)
               | anyauth (Arcade: accepts any bearer token) | open (Arcade: no authentication at all)
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

from mocklib import serve

PRODUCT = os.environ.get("L6317_PRODUCT", "")
VULN = os.environ.get("L6317_VARIANT", "patched") == "vuln"
MODE = os.environ.get("L6317_MODE", "")


def signed_with(token, key):
    head, _, sig = token.rpartition(".")
    good = base64.urlsafe_b64encode(hmac.new(key, head.encode(), hashlib.sha256).digest()).rstrip(b"=")
    return hmac.compare_digest(good, sig.encode())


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

    def do_GET(self):
        url = urlsplit(self.path)
        getattr(self, "_" + PRODUCT)(url.path, parse_qs(url.query))

    def _astro(self, path, query):
        if path != "/":
            self._send(404, "Not found")
            return
        generator = "Hugo v0.120.0" if MODE == "other" else "Astro v5.15.7" if VULN else "Astro v5.15.8"
        self._send(200, '<!DOCTYPE html><html><head><meta name="generator" content="%s"></head><body>Home</body></html>'
                   % generator, "text/html")

    def _arcade(self, path, query):
        # 1.9.1 does not serve the worker routes at all without a secret; "other" is a worker with its own secret.
        if path != "/worker/tools" or (not VULN and MODE == ""):
            self._send(404, '{"detail":"Not Found"}', "application/json")
            return
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        key = b"a-long-random-secret" if MODE == "other" else b"dev"
        if MODE == "open" or (token and (MODE == "anyauth" or signed_with(token, key))):
            self._send(200, json.dumps([{"name": "Greet", "fully_qualified_name": "Lab.Greet",
                                         "toolkit": {"name": "Lab"}}]), "application/json")
        else:
            self._send(401, '{"detail":"Not authenticated"}', "application/json")

    def _wordpress_file(self, path, wanted, body, ct):
        prefix = "/blog" if MODE == "subdir" else ""
        if path == prefix + wanted:
            self._send(200, body, ct)
        else:
            self._send(404, "Not found")

    def _give(self, path, query):
        version = "4.13.1" if VULN else "4.13.2"
        title = "Another Donation Box" if MODE == "other" else "GiveWP - Donation Plugin and Fundraising Platform"
        self._wordpress_file(path, "/wp-content/plugins/give/readme.txt",
                             "=== %s ===\nContributors: givewp\nStable tag: %s\n" % (title, version), "text/plain")

    def _konte(self, path, query):
        version = "2.4.6" if VULN else "2.4.7"
        name = "Kontent" if MODE == "other" else "Konte"
        self._wordpress_file(path, "/wp-content/themes/konte/style.css",
                             "/*\nTheme Name: %s\nAuthor: UIX Themes\nVersion: %s\n*/\n" % (name, version), "text/css")

    def _evershop(self, path, query):
        if path == "/":
            asset = "/static/app.js" if MODE == "other" else "/assets/frontStore/homepage/client/0a1b.js"
            self._send(200, '<html><head><title>Shop</title></head><body><script src="%s"></script></body></html>' % asset,
                       "text/html")
            return
        src = query.get("src", [""])[0]
        if path != "/images" or not src or "w" not in query:
            self._send(404, "Not Found")
            return
        # A fixed store only fetches allowed hosts. The reply is never an image.
        if VULN and src.startswith(("http://", "https://")):
            try:
                urlopen(src, timeout=5).read(64)
            except OSError:
                pass
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
