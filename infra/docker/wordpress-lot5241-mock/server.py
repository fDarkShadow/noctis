#!/usr/bin/env python3
"""WordPress stand-in for five plugins (CVE-2024-13431, -13434, -13467, -13492, -13508)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "other": another plugin answers at the same places; "noform": no page shows the inventory.
VARIANT = os.environ.get("LOT_VARIANT", "")

# product: (readme path under /wp-content/plugins, affected readme, fixed readme)
READMES = {
    "wp-inventory-manager": (
        "/wp-inventory-manager/readme.txt",
        "=== WP Inventory Manager ===\nStable Tag: 2.1.0.2\n\n== Changelog ==\n\n= 2.3.2 =\n* fix\n\n= 2.1.0 =\n",
        "=== WP Inventory Manager ===\nStable Tag: 2.3.3\n\n== Changelog ==\n\n= 2.3.3 =\n* fix\n\n= 2.3.2 =\n"),
    # no fixed release exists: the "patched" host stands for a later one
    "cf7-spam-blocker": (
        "/wp-contact-form7-email-spam-blocker/README.txt",
        "=== WP Contact Form7 Email Spam Blocker ===\nStable tag: 5.1\n\n== Changelog ==\n\n= 1.0 =\nLaunched\n",
        "=== WP Contact Form7 Email Spam Blocker ===\nStable tag: 5.1\n\n== Changelog ==\n\n= 1.0.1 =\nFix\n\n= 1.0 =\n"),
    "guten-free-options": (
        "/guten-free-options/readme.txt",
        "=== Guten Free Options ===\nStable tag: trunk\n\n== Changelog ==\n\n= 0.9.5 =\n* hotfix\n\n= 0.9.4 =\n",
        "=== Guten Free Options ===\nStable tag: 0.9.6\n\n== Changelog ==\n\n= 0.9.6 =\n* escaping\n\n= 0.9.5 =\n"),
    "booking-package": (
        "/booking-package/readme.txt",
        "=== Booking Package ===\nStable tag: 1.6.72\n\n== Changelog ==\n\n= 1.6.72 =\n* Fixed a bug.\n",
        "=== Booking Package ===\nStable tag: 1.6.73\n\n== Changelog ==\n\n= 1.6.73 =\n* Fixed a bug.\n\n= 1.6.72 =\n"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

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
        path, old, new = READMES.get(PRODUCT, (None, None, None))
        if path and url.path == "/wp-content/plugins" + path:
            text = old if VULN else new
            if VARIANT == "other":
                text = "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n"
            return self._send(200, text, "text/plain")
        if PRODUCT == "simply-schedule-appointments" and "ssa_embed" in query:
            return self.embed(query)
        if PRODUCT == "wp-inventory-manager" and VARIANT != "noform":
            return self.inventory(url, query)
        if url.path == "/":
            return self._send(200, "<html><body>Blog</body></html>")
        return self._send(404, "Not found")

    def embed(self, query):
        value = query.get("accent_color", ["ff0000"])[0]
        # the fixed release only keeps hex and rgba() colours
        if not VULN:
            value = "rgba(0,0,0,1)"
        # "other": a page that echoes the value without being this plugin
        asset = "other-booking" if VARIANT == "other" else "simply-schedule-appointments"
        return self._send(200, '<!DOCTYPE html><html><head><link href="/wp-content/plugins/%s/a.css">'
                               "<style>:root { --mdc-theme-primary: %s; }</style></head><body></body></html>"
                               % (asset, value))

    def inventory(self, url, query):
        if "rest_route" in query:
            host = self.headers.get("Host", "localhost")
            return self._send(200, '[{"link":"http:\\/\\/%s\\/stock\\/"}]' % host, "application/json")
        # the plugin's assets are on every page of the site, listing or not
        assets = "<style>.wpinventory_message{color:red}</style><script>var wpinventory = {};</script>"
        if url.path == "/" or url.path.startswith("/page"):
            links = "".join('<a href="/page%d/">p</a>' % i for i in range(6))
            return self._send(200, '<html>%s<body>%s<a href="/stock/">Stock</a></body></html>' % (assets, links))
        if url.path != "/stock/":
            return self._send(404, "Not found")
        message = query.get("message", [""])[0]
        if not VULN or VARIANT == "other":
            message = html.escape(message)
        box = "wpinventory_message" if VARIANT != "other" else "shop-message"
        return self._send(200, '%s<div class="%s">%s</div><p class="%s">No Inventory Items</p>'
                          % (assets, box, message, "wpinventory_warning" if VARIANT != "other" else "empty"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
