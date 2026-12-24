#!/usr/bin/env python3
"""WordPress + MultiVendorX CVE-2025-0493 mock.

MVX_MODE: vuln (4.2.14, includes the file named by tabname), patched (4.2.15, sanitised name),
catchall (answers every AJAX request with an OPML document), other (no MultiVendorX),
hidden (vulnerable version announced, proof blocked),
legacy (3.8.0, wcmp_ action, long readme title), noreadme (vulnerable, readme.txt blocked, REST API up).
"""
import os
import posixpath
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MVX_MODE", "patched")
PREFIX = os.environ.get("MVX_PREFIX", "")
VERSION = os.environ.get("MVX_VERSION") or {"patched": "4.2.15", "legacy": "3.8.0"}.get(MODE, "4.2.14")
PLUGIN = "/wp-content/plugins/dc-woocommerce-multi-vendor"
OPML = (b'<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for Mock</title>\n'
        b'\t\t<!-- generator="WordPress/6.7.2" -->\n\t</head>\n\t<body>\n</body>\n</opml>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        title = "MultiVendorX - The Ultimate WooCommerce Multivendor Marketplace Solution"
        if MODE == "legacy":
            title = "Multivendor Marketplace Solution for WooCommerce - WC Marketplace"
        if MODE == "noreadme" and self.path == PREFIX + "/?rest_route=/":
            self._send(200, '{"namespaces":["wp\\/v2","multivendorx\\/v1"]}', "application/json")
        elif MODE not in ("other", "noreadme") and self.path == PREFIX + PLUGIN + "/readme.txt":
            self._send(200, f"=== {title} ===\n"
                            f"Stable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        action = form.get("action", [""])[0]
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._send(200, OPML, "text/xml")
        prefix = "wcmp" if MODE == "legacy" else "mvx"
        if action != prefix + "_announcements_refresh_tab_data" or MODE == "other":
            return self._send(400, "0")
        tab = form.get("tabname", [""])[0].replace("_", "-")
        if MODE in ("vuln", "legacy", "noreadme"):
            base = "/wp/wp-content/plugins/dc-woocommerce-multi-vendor/templates/vendor-dashboard/vendor-announcements"
            target = posixpath.normpath(f"{base}/vendor-announcements{tab}.php")
            if target == "/wp/wp-links-opml.php":
                return self._send(200, OPML, "text/xml")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
