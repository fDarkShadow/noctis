#!/usr/bin/env python3
"""Mock of the WordPress plugins of lot 6188 (one product per container, LOT6188_PRODUCT)."""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6188_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6188_PRODUCT", "")
VARIANT = os.environ.get("LOT6188_VARIANT", "")
BASE = "/blog" if VARIANT == "subdir" else ""

# product: (slug, readme title, vulnerable version, fixed version)
PRODUCTS = {
    "affiliatelinks": ("affiliate-links", "Affiliate Links - Link Cloaking and Management", "3.1.0", "3.2.0"),
    "questionanswer": ("question-answer", "Question Answer", "1.2.70", "1.2.71"),
    "gbgallery": ("gb-gallery-slideshow", "GB Gallery Slideshow", "1.6", "1.7"),
    "serped": ("serped-net", "SERPed.net", "3.8", "4.6"),
    "cart66": ("cart66-cloud", "Cart66 Cloud :: WordPress Ecommerce The Easy Way", "2.3.7", "2.3.8"),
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

    def _page(self, body):
        self._send(200, "<!DOCTYPE html><html><head><title>lab</title></head><body>" + body + "</body></html>")

    def _route(self, form):
        if PRODUCT not in PRODUCTS:
            return self._send(404, "not found")
        slug, title, old, new = PRODUCTS[PRODUCT]
        url = urlsplit(self.path)
        if not url.path.startswith(BASE + "/"):
            return self._send(404, "not found")
        path, query = url.path[len(BASE):], parse_qs(url.query)
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            if VARIANT == "other":
                title = "Another Plugin"
            # published readmes of some of these plugins start with a byte order mark and indent their headers
            return self._send(200, f"\ufeff=== {title} ===\r\n\tStable tag: {old if VULN else new}\r\n",
                              "text/plain; charset=utf-8")
        if VARIANT in ("other", "noform"):
            return self._page("<h1>Home</h1>") if path == "/" else self._send(404, "not found")
        if PRODUCT == "questionanswer":
            if query.get("rest_route") == ["/wp/v2/pages"]:
                return self._send(200, '[{"link":"http:\\/\\/lab' + BASE.replace("/", "\\/") + '\\/?page_id=5"}]',
                                  "application/json")
            if path == "/" and query.get("page_id") == ["5"]:
                name = re.sub(r"<[^>]*>", "", form.get("qa_contact_name", [""])[0])
                # WordPress adds slashes to posted quotes; 1.2.71 removes them and escapes the value
                name = name.replace('"', '\\"') if VULN else escape(name)
                return self._page(f'<form method="post"><input type="text" value="{name}" name="qa_contact_name">'
                                  "</form>")
        if PRODUCT == "cart66" and path == "/" and query.get("pagename") == ["page-slurp-template"]:
            name = query.get("cc_page_name", [""])[0]
            if not VULN:
                name = escape(name)
            return self._page(f'<h1 class="wp-block-post-title">{name[:1].upper() + name[1:]}</h1>')
        if path == "/":
            return self._page("<h1>Home</h1>")
        return self._send(404, "not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
