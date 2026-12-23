#!/usr/bin/env python3
"""WordPress plugins of lot 368: all-in-one-intranet, trinity-backup, newsletters-lite, syncee, stylish-cost-calculator."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT368_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT368_PRODUCT", "other")
CATCHALL = os.environ.get("LOT368_CATCHALL") == "1"   # answers the proof body to every request
BLOCKED = os.environ.get("LOT368_BLOCKED") == "1"     # readme reachable, proof endpoint refused

# product: (slug, readme title, vulnerable version, fixed version, line ending)
READMES = {
    "intranet": ("all-in-one-intranet", "Intranet & Private Site - All-In-One Intranet", "1.8.1", "1.9.0", "\n"),
    "trinity": ("trinity-backup", "Trinity Backup - Backup, Migrate, Restore, Clone & Schedule Backups", "2.0.9", "2.0.10", "\n"),
    "newsletters": ("newsletters-lite", "Newsletters", "4.13", "4.14", "\r\n"),
    "syncee": ("syncee-global-dropshipping", "Syncee Premium Dropshipping & Wholesale", "1.0.27", "1.0.28", "\r\n"),
    "scc": ("stylish-cost-calculator", "Stylish Cost Calculator - Quote Generator", "8.3.9", "8.3.10", "\n"),
    "other": ("akismet", "Akismet Anti-spam", "1.0.0", "1.0.0", "\n"),
}
JOB = "shop-example-20261201-101500-a1b2c3d4e5f6"
OPML = '<?xml version="1.0"?>\n<opml version="1.0"><head><title>Links</title></head><body></body></opml>\n'
SHOP = json.dumps({"success": True, "data": {"domain": "http://shop.example", "currency": "EUR", "weightUnit": "kg"}},
                  separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        route = parse_qs(url.query).get("rest_route", [""])[0]
        slug, title, old, new, eol = READMES[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            version = old if VULN else new
            return self._send(200, eol.join([f"=== {title} ===", "Contributors: x", f"Stable tag: {version}", ""]))
        if PRODUCT == "intranet":
            if route == "/":
                return self._send(401, '{"code":"not-logged-in","message":"REST API Requests must be authenticated '
                                       'because All-In-One Intranet is active"}', "application/json")
            if CATCHALL or (path == "/wp-links-opml.php" and VULN and not BLOCKED):
                return self._send(200, OPML, "text/xml")
            if path == "/wp-links-opml.php":
                return self._send(200, "<html><title>Log In</title></html>", "text/html")
        if PRODUCT == "trinity":
            base = "/wp-content/uploads/trinity-backup/"
            if CATCHALL:
                return self._send(200, JOB)
            if path.startswith(base):
                if not VULN or BLOCKED:
                    return self._send(403, "Forbidden")
                if path == base + "_current_job.txt":
                    return self._send(200, JOB)
                if path == f"{base}{JOB}/{JOB}.trinity":
                    return self._send(200, "TRINITY", "application/octet-stream")
        if PRODUCT == "syncee" and route.startswith("/syncee/retailer/v1/"):
            if CATCHALL or (VULN and not BLOCKED and route.endswith("/getShopData")):
                return self._send(200, SHOP, "application/json")
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
