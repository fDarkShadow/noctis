#!/usr/bin/env python3
"""Mock of WordPress with one of the plugins of lot 5326 (WP_PRODUCT), in a WP_MODE:
"" (release given by the image), other (plugin absent), norest (REST API closed),
allrefused (every REST page request refused), noreadme (behaviour without a plugin readme),
oldtitle (readme title of older releases), freeplugin (the free plugin of the same slug), asset (no readme, stylesheet version on the front page)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("WP5326_MODE", "patched") == "vuln"
MODE = os.environ.get("WP_MODE", "")
PRODUCTS = {'rc': {'slug': 'restrict-content', 'readme': 'readme.txt', 'title': 'Membership Plugin - Restrict Content', 'vuln': '3.2.13', 'fixed': '3.2.14'}, 's404': {'slug': '404-solution', 'readme': 'readme.txt', 'title': '404 Solution', 'vuln': '2.35.17', 'fixed': '2.35.18'}, 'pod': {'slug': 'podlove-podcasting-plugin-for-wordpress', 'readme': 'readme.txt', 'title': 'Podlove Podcast Publisher', 'vuln': '4.0.11', 'fixed': '4.0.12'}, 'sr': {'slug': 'simple-restrict', 'readme': 'README.txt', 'title': 'Simple Restrict', 'vuln': '1.2.7', 'fixed': '1.2.8'}, 'ev': {'slug': 'eventer', 'readme': 'readme.txt', 'title': 'Eventer', 'vuln': '3.9.9.5', 'fixed': '4.0.0'}}
P = PRODUCTS.get(os.environ.get("WP_PRODUCT", ""), PRODUCTS["rc"])
VERSION = P["vuln"] if VULN else P["fixed"]
REFUSED = '{"success":false,"data":"Sorry, this content is restricted"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        installed = MODE != "other"
        if url.path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            if MODE == "norest" or not installed or P["slug"] != "simple-restrict":
                return self._send(401, '{"code":"rest_disabled"}', "application/json")
            if MODE == "allrefused":
                return self._send(403, REFUSED, "application/json")
            term = query.get("search", [""])[0]
            if term and (not VULN or term != "e"):
                body = '[{"id":1,"title":{"rendered":"Public page"}}]' if term == "e" else "[]"
                return self._send(200, body, "application/json")
            return self._send(403, REFUSED, "application/json")
        if url.path == "/wp-content/plugins/%s/%s" % (P["slug"], P["readme"]) and installed and MODE not in ("asset", "noreadme"):
            title = "WordPress Membership Plugin - Restrict Content" if MODE == "oldtitle" else P["title"]
            extra = "Use the [eventer_submit_form] shortcode.\n" if MODE == "freeplugin" else ""
            return self._send(200, "=== %s ===\nContributors: mock\nStable tag: %s\n\n== Description ==\n"
                              % (title, VERSION) + extra, "text/plain")
        if url.path == "/" and not url.query and MODE == "asset":
            return self._send(200, '<link rel="stylesheet" href="/wp-content/plugins/%s/css/admin-font.css?ver=%s">'
                              % (P["slug"], VERSION))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
