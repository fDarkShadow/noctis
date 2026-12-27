#!/usr/bin/env python3
"""Shared mock of the lot 5130 WordPress XSS tests. LOT5130_MODE=vuln serves the affected readme files and the raw
search term; anything else serves later readme versions and escapes it. LOT5130_CASE: other-theme (another theme
reflects the term), echo (catch-all that reflects without the theme's search form)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5130_MODE", "patched") == "vuln"
CASE = os.environ.get("LOT5130_CASE", "")

# slug: (readme head, affected Stable tag, later Stable tag)
READMES = {
    "od-photogallery-plugin": ("=== Plugin Name ===\r\nDonate link: http://www.ondrejd.info/projects/wordpress-plugins/"
                               "od-wp-photogallery-plugin/", "0.5.3", "0.5.4"),
    "user-referral-free": ("=== User Referral ( Free ) - Points, Rewards ===", "8.0", "9.0"),
    "sendsms": ("=== SendSMS ===", "1.2.9", "1.3.0"),
    "html-forms": ("=== HTML Forms - Simple WordPress Forms Plugin ===", "1.4.1", "1.4.2"),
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

    def do_GET(self):
        url = urlsplit(self.path)
        for slug, (head, old, new) in READMES.items():
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                tag = "* Stable Tag:           " if slug == "user-referral-free" else "Stable tag: "
                return self._send(200, "%s\r\n%s%s\r\n" % (head, tag, old if VULN else new), "text/plain")
        query = parse_qs(url.query)
        if url.path == "/" and "s" in query:
            # WordPress adds a backslash before quotes in $_GET.
            value = query["s"][0].replace('"', '\\"')
            if CASE == "echo":
                return self._send(200, '<link href="/wp-content/themes/simplecharm/style.css">name="s" value="'
                                  + value + '"')
            if not VULN:
                value = html.escape(value)
            theme = "twentytwentyfour" if CASE == "other-theme" else "simplecharm"
            form = "search-form" if CASE == "other-theme" else "simplecharm-advanced-search-form"
            return self._send(200, "<html><head><link rel='stylesheet' href='/wp-content/themes/%s/style.css' /></head>"
                              '<body><form id="%s"><input type="search" class="search-field" name="s" value="%s">'
                              "</form></body></html>" % (theme, form, value))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
