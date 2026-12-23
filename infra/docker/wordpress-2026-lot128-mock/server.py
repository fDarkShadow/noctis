#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

# Three WordPress plugins (CVE-2026-18391, -15039, -18474). WP Directory Kit answers follow a real
# WordPress + 1.5.5 / 1.5.6 multi select search form.
# Modes: vuln, patched, other (no plugin), default_field (vulnerable WDK with the default tree dropdown),
# echo (reflects the query and selects an entry for any request), asset (giftware without readme.txt).
MODE = os.environ.get("WPL128_MODE", "patched")
VULN = MODE in ("vuln", "default_field", "asset")
P = "/wp-content/plugins/"
NAMES = ["North", "South", "East"]


def readme(name, version):
    return "=== %s ===\nContributors: x\nStable tag: %s\n\n== Changelog ==\n" % (name, version)


def select(field, value):
    if MODE == "default_field":
        return '<select name="%s" class="wdk-control"><option value="0">All</option></select>' % field
    ids = []
    m = re.fullmatch(r"0\) OR (\d+)=(\d+)-- -", value)
    if MODE == "echo":
        ids = [1]
    elif m and VULN and m.group(1) == m.group(2):
        ids = [1, 2, 3]
    elif value.isdigit() and 0 < int(value) <= 3:
        ids = [int(value)]
    opts = "".join('<option selected="selected" value="%d">%s</option>' % (i, NAMES[i - 1]) for i in ids)
    return ('<select data-ajax="/wp-admin/admin-ajax.php" name="%s[]" data-table="location_m"  data-placeholder="All" '
            'class="form-control select_ajax" id="wdk_select2_0" multiple="">%s</select>' % (field, opts))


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
        path = url.path
        query = parse_qs(url.query)
        if MODE == "other":
            if path == "/":
                return self._send(200, "<html><head><title>Blog</title></head><body>hello</body></html>")
            return self._send(404, "not found")
        if path == P + "woocommerce-subscriptions/changelog.txt":
            v = "9.0.0" if VULN else "8.8.2"
            return self._send(200, "*** WooCommerce Subscriptions Changelog ***\n\n2026-06-23 - version %s\n* Fix: x.\n\n2026-06-04 - version 8.8.1\n* Fix: y.\n" % v, "text/plain")
        if path == P + "giftware/readme.txt" and MODE != "asset":
            return self._send(200, readme("Gift Cards For WooCommerce Pro", "4.2.9" if VULN else "4.2.10"), "text/plain")
        if path == P + "wpdirectorykit/README.txt" or path == P + "wpdirectorykit/readme.txt":
            return self._send(200, readme("WP Directory Kit", "1.5.5" if VULN else "1.5.6"), "text/plain")
        if path == "/directory-search/":
            body = ""
            for field in ("search_location", "search_category"):
                value = query.get(field + "[]", [""])[0]
                body += select(field, value)
            return self._send(200, "<html><body>%s</body></html>" % body)
        if path == "/":
            v = "4.2.9" if VULN else "4.2.10"
            return self._send(200, '<html><head><meta name="generator" content="WordPress 6.8" />'
                              '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                              '<script src="/wp-content/plugins/giftware/public/js/giftware-public.js?ver=%s"></script>'
                              '</head><body></body></html>' % v)
        self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
