#!/usr/bin/env python3
"""WordPress mock for five plugins (lot 5297). WP_LOT5297_MODE: vuln, patched, noajax, echo, other."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WP_LOT5297_MODE", "patched")
OLD = MODE != "patched"

# slug: (readme file, readme title, affected version, fixed version)
PLUGINS = {
    "amazon-auto-links": ("readme.txt", "Auto Amazon Links - Amazon Associates Affiliate Plugin", "5.4.2", "5.4.3"),
    "woo-shipping-dpd-baltic": ("README.txt", "DPD Baltic Shipping", "1.2.83", "1.2.84"),
    "popularis-extra": ("readme.txt", "Popularis Extra", "1.2.6", "1.2.7"),
    "yotpo-social-reviews-for-woocommerce": (
        "readme.txt", "Yotpo: Product & Photo Reviews for WooCommerce", "1.7.9", "1.8.0"),
}
ICON = "/wp-content/plugins/estatik-mortgage-calculator/public/images/info.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            # A catch-all that repeats any parameter raw in an HTML page.
            return self._send(200, "<html>%s</html>" % "".join(v[0] for v in query.values()), "text/html")
        for slug, (name, title, old, new) in PLUGINS.items():
            if url.path == f"/wp-content/plugins/{slug}/{name}":
                if MODE == "other":
                    title = "Some Other Plugin"
                return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {old if OLD else new}\n")
        if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["search_pudo"]:
            if MODE in ("noajax", "other"):
                return self._send(200, "0", "text/html")
            value = query.get("search_value", [""])[0]
            value = value.replace('"', '\\"') if OLD else html.escape(value.replace('"', '\\"'))
            return self._send(200, f'<input type="text" class="js--pudo-search" value="{value}" style="width:100%">'
                                   '<li class="pudo" data-value="">The Pickup Point is empty</li>', "text/html")
        if url.path == ICON and OLD and MODE != "other":
            color = query.get("color", [""])[0]
            fill = f' style="fill:{color}"' if color else ""
            return self._send(200, '<?xml version="1.0" encoding="iso-8859-1"?>\n'
                              '<svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 65 65">\n'
                              f'\t<g{fill}>\n<circle cx="33" cy="19" r="3"/>\n\t</g>\n</svg>', "image/svg+xml")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
