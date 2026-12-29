#!/usr/bin/env python3
# WordPress with the Bee Quick Gallery plugin (CVE-2025-8400).
# BEE_MODE: vuln prints bee_gallery_page as sent; patched escapes it and announces a later release.
# BEE_VARIANT: front (the home page lists a post with the gallery and the REST search returns nothing), nopage (no gallery page), readme (no gallery page and
# no asset on the home page), escaped (affected version number, value printed escaped), other (another gallery plugin).
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("BEE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("BEE_VARIANT", "")
PLUGIN = "/wp-content/plugins/bee-quick-gallery"
VERSION = "1.0.0" if VULN else "1.0.1"
README = "=== Image Gallery  ===\nContributors:aumsrini\nStable tag: %s\n" % ("4.3" if VULN else "4.4")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, data, ctype="text/html"):
        data = data.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def gallery(self, query):
        value = parse_qs(query).get("bee_gallery_page", ["1"])[0]
        if not VULN or VARIANT == "escaped":
            value = html.escape(value)
        return ('<div id="bee-quick-grid-gallery" class="bee-quick-grid-gallery"></div>'
                "<p>(Page: %s of 1)</p>" % value)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "other":
            if url.path == "/":
                return self.reply(200, '<link href="/wp-content/plugins/other-gallery/a.css?ver=1.0.0">')
            return self.reply(404, "Not found")
        if url.path == PLUGIN + "/README.txt":
            return self.reply(200, README, "text/plain")
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path == "/" and route:
            if route == "/wp/v2/pages" and VARIANT in ("", "escaped"):
                return self.reply(200, '[{"link":"http:\\/\\/wp.example\\/gallery\\/"}]', "application/json")
            return self.reply(200, "[]", "application/json")
        if url.path == "/":
            body = "<html><body>Blog</body></html>"
            if VARIANT != "readme":
                body += '<link href="%s/public/css/bee-quick-gallery-public.css?ver=%s">' % (PLUGIN, VERSION)
                body += "<script>new CBPGridGallery( document.getElementById( 'bee-quick-grid-gallery' ) );</script>"
            if VARIANT == "front":
                body += self.gallery(url.query)
            return self.reply(200, body)
        if url.path == "/gallery/" and VARIANT in ("", "escaped"):
            return self.reply(200, self.gallery(url.query))
        return self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
