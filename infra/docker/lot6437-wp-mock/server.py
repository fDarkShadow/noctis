#!/usr/bin/env python3
"""Mock of two WordPress plugins: ElementsKit (PRODUCT=ek) and VidoRev Extensions (PRODUCT=vidorev)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LAB_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "ek")
OTHER = os.environ.get("OTHER") == "1"
# no draft among the first ids
NO_DRAFT = os.environ.get("NO_DRAFT") == "1"
# every post lookup is refused, public ones too
CLOSED_REST = os.environ.get("CLOSED_REST") == "1"
# the first draft is password protected: the route returns nothing for it
PASSWORD_DRAFT = os.environ.get("PASSWORD_DRAFT") == "1"
# plugin files present but switched off: no mega menu route
NO_ROUTE = os.environ.get("NO_ROUTE") == "1"
# VidoRev without readme.txt: the version only shows on asset addresses
NO_README = os.environ.get("NO_README") == "1"
# home page assets of the plugin carry only bundled library or WordPress versions
LIBS_ONLY = os.environ.get("LIBS_ONLY") == "1"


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

    def _json(self, code, body):
        self._send(code, body, "application/json; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "ek":
            self._ek(url.path, query)
        else:
            self._vidorev(url.path)

    def _ek(self, path, query):
        version = "3.4.0" if VULN else "3.4.1"
        if path == "/wp-content/plugins/elementskit-lite/readme.txt":
            title = "Another plugin" if OTHER else "ElementsKit Elementor addons"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n"
                                   f"ElementsKit Elementor Addons Version: {version} (2025-01-27)\n", "text/plain")
        route = query.get("rest_route", [""])[0]
        if route.startswith("/elementskit/v1/megamenu/megamenu_content"):
            if NO_ROUTE:
                return self._json(404, '{"code":"rest_no_route","message":"No route was found.","data":{"status":404}}')
            item = query.get("id", [""])[0]
            # 2 is a published page, 3 a draft, the others do not exist
            if item == "2" or (item == "3" and VULN and not PASSWORD_DRAFT):
                return self._json(200, '""')
            return self._json(200, "")
        forbidden = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'
        if route == "/wp/v2/pages":
            return self._json(401, forbidden) if CLOSED_REST else self._json(200, '[{"id":2}]')
        if route.startswith("/wp/v2/"):
            kind, _, item = route[len("/wp/v2/"):].partition("/")
            if CLOSED_REST or (kind == "pages" and item == "3" and not NO_DRAFT):
                return self._json(401, forbidden)
            if kind == "pages" and item == "2":
                return self._json(200, '{"id":2}')
            return self._json(404, '{"code":"rest_post_invalid_id","message":"Invalid post ID.","data":{"status":404}}')
        if path == "/":
            return self._send(200, "<html><body>Site</body></html>")
        self._send(404, "Not found")

    def _vidorev(self, path):
        version = "2.9.9.9.9.9.5" if VULN else "2.9.9.9.9.9.6"
        base = "/wp-content/plugins/vidorev-extensions"
        if path == f"{base}/readme.txt" and not (NO_README or LIBS_ONLY):
            title = "Another plugin" if OTHER else "VidoRev Extensions"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if path == "/":
            asset = "another-plugin" if OTHER else "vidorev-extensions"
            links = [f"/wp-content/plugins/{asset}/assets/lib/swiper.min.js?ver=2.0.7",
                     f"/wp-content/plugins/{asset}/assets/style.css?ver=6.7.1"]
            if not LIBS_ONLY:
                links.append(f"/wp-content/plugins/{asset}/assets/front.js?ver={version}")
            tags = "".join(f'<script src="{link}"></script>' for link in links)
            return self._send(200, f"<html><head>{tags}</head><body>Videos</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
