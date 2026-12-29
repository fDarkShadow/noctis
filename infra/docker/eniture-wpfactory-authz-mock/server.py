#!/usr/bin/env python3
"""WordPress mock for the CVE-2025-30915, CVE-2025-30959 and CVE-2025-31581 feeds.

WP_PRODUCT: wwe | xml | video
WP_MODE:    vuln | patched
WP_VARIANT: other (product absent) | silent (ajax/script reply not usable) |
            inactive (xml: action not registered) | blocked (video: script refused) |
            catchall (every path under the plugin and admin-ajax answers an empty 200)
MOCK_PREFIX: sub-directory WordPress is installed in
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "")
VULN = os.environ.get("WP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WP_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product: (slug, readme header, vulnerable version, fixed version)
PLUGINS = {
    "wwe": ("small-package-quotes-wwe-edition",
            "\ufeff=== Small Package Quotes - Worldwide Express Edition ===", "5.2.19", "5.2.20"),
    "xml": ("product-xml-feeds-for-woocommerce",
            "=== Product XML Feed Manager for WooCommerce - Google Shopping, Social Sites, Skroutz & More ===",
            "2.9.2", "2.9.3"),
    # no fixed release exists: the patched mock stands for a later one
    "video": ("wp-video-playlist", "WP Video Playlist\n\nPlugin Name: WP Video Playlist", "1.1.2", "1.2.0"),
}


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

    def do_GET(self):
        u = urlsplit(self.path)
        if VARIANT == "other" or PRODUCT not in PLUGINS or not u.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        slug, header, vuln, fixed = PLUGINS[PRODUCT]
        v = vuln if VULN else fixed
        path = u.path[len(PREFIX):]
        plugin = "/wp-content/plugins/%s/" % slug
        if path == plugin + "readme.txt":
            readme = "%s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Changes.\n" % (header, v, v)
            return self._send(200, readme, "text/plain")
        if VARIANT == "catchall" and (path.startswith(plugin) or path == "/wp-admin/admin-ajax.php"):
            return self._send(200, "")
        if path == "/wp-admin/admin-ajax.php":
            action = parse_qs(u.query).get("action", [""])[0]
            if PRODUCT == "xml" and action == "generate_xml_external" and VARIANT != "inactive":
                if VARIANT == "silent":
                    return self._send(503, "Service unavailable")
                return self._send(200, "" if VULN else "0")
            return self._send(400, "0")
        if PRODUCT == "video" and path == plugin + "inc/ajax/ajax.php":
            if VARIANT == "blocked":
                return self._send(403, "Forbidden")
            if VARIANT == "silent":
                return self._send(500, "")
            warning = ('<br />\n<b>Warning</b>:  Undefined array key "option" in <b>/var/www/html%s'
                       'inc/ajax/ajax.php</b> on line <b>7</b><br />\n' % plugin)
            return self._send(200, warning if VARIANT == "warnings" else "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
