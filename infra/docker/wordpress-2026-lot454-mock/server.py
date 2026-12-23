#!/usr/bin/env python3
"""WordPress plugins of the five lot 454 tests (LOT454_PRODUCT picks one).

LOT454_VARIANT: "other" (another product), "catchall" (answers 1 to every AJAX call),
"nolog" (no readable log), "nohandler" (WooCommerce off), "emptyindex" (search returns nothing). LOT454_PREFIX: web root.
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT454_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT454_PRODUCT", "zhbackup")
VARIANT = os.environ.get("LOT454_VARIANT", "")
PREFIX = os.environ.get("LOT454_PREFIX", "")
KEY = "MockManagementKey0123456789abcdefMock"

# product -> (slug, readme title, vulnerable version, fixed version)
PLUGINS = {
    "zhbackup": ("zhbackup", "ZHBackup - Backup, Restore & Migration", "2.4.2", "2.4.3"),
    "thankyou": ("woo-thank-you-page-customizer", "Thanko Thank You Page Customizer for WooCommerce", "1.2.2", "1.2.3"),
    "shirt": ("woo-shirt-product-designer", "Shirt Product Designer for WooCommerce", "1.0.4", None),
    "siteskite": ("siteskite", "SiteSkite MCP AI - Connector", "2.1.5", "2.1.6"),
    "wpfts": ("fulltext-search", "WP Fast Total Search - The Power of Indexed Search", "1.82.284", "1.83.286"),
}
SLUG, TITLE, OLD, NEW = PLUGINS[PRODUCT]
VERSION = OLD if VULN else NEW


def readme():
    if VARIANT == "other":
        return "=== Another Plugin ===\nStable tag: 1.0.0\n"
    if PRODUCT == "thankyou":
        return ("=== %s ===\nStable tag: trunk\n\n== Changelog ==\n\n2026.09.17 - version %s\n- Fixed\n\n"
                "2026.06.20 - version 1.2.1\n- Updated\n") % (TITLE, VERSION)
    bom = "\ufeff" if PRODUCT == "wpfts" else ""
    return "%s=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n" % (bom, TITLE, VERSION, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        path = urlsplit(self.path).path
        return path[len(PREFIX):] if path.startswith(PREFIX) else None

    def do_GET(self):
        path = self._path()
        # no fixed release of the shirt designer exists: the patched site has removed it
        removed = PRODUCT == "shirt" and not VULN
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG and not removed:
            return self._send(200, readme())
        today = time.strftime("%Y-%m-%d", time.gmtime())
        if (PRODUCT == "siteskite" and VARIANT != "nolog"
                and path == "/wp-content/uploads/siteskite-logs/siteskite-%s.log" % today):
            entry = {
                "timestamp": today + "T00:00:01+00:00", "level": "info",
                "message": "Incremental mode update request received",
                "context": {"headers": {"x_siteskite_key": [KEY] if VULN else "[REDACTED]"}},
            }
            return self._send(200, json.dumps(entry, separators=(",", ":")) + "\n")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(),
                        keep_blank_values=True)
        if self._path() != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action", [""])[0]
        if VARIANT == "catchall":
            return self._send(200, "1")
        if PRODUCT == "shirt" and VULN and VARIANT != "nohandler" and action == "spdfw_delete_addon":
            return self._send(200, "1")
        if PRODUCT == "wpfts" and action == "wpfts_autocomplete":
            results = [] if VARIANT == "emptyindex" else [{"label": "Sample Page", "link": "http://wp/sample-page/"}]
            if VULN and "form_data[post__in][]" in form:
                results = []
            return self._send(200, json.dumps(results, separators=(",", ":")), "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
