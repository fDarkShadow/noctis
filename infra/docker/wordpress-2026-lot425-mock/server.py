#!/usr/bin/env python3
"""WordPress pages for the SupportCandy and Supsystic plugin checks.

WP_PRODUCT picks the plugin. WP_MODE is vuln / patched / other (a site without the plugin) /
catchall (answers every request with the same empty listing).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "supportcandy")
MODE = os.environ.get("WP_MODE") or os.environ.get("MOCK_MODE", "patched")
# product: (readme title, vulnerable version, patched version)
PLUGINS = {
    "supportcandy": ("SupportCandy - Helpdesk & Customer Support Ticket System", "3.5.1", "3.5.2"),
    "google-maps-easy": ("Easy Google Maps", "1.13.0", "1.14.0"),
    "ultimate-maps-by-supsystic": ("Ultimate Maps by Supsystic", "1.3.3", "1.5.0"),
    "popup-by-supsystic": ("Smart Popup by Supsystic", "1.13.0", "1.13.1"),
}
TITLE, VULN, FIXED = PLUGINS[PRODUCT]
LISTING = '{"code":0,"error":false,"errors":[],"messages":[],"html":"","data":[],"page":0,"total":0,"rows":[],"records":0}'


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
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body>A site about gardening.</body></html>")
        if MODE == "catchall":
            return self._send(200, LISTING)
        if url.path == f"/wp-content/plugins/{PRODUCT}/readme.txt":
            version = VULN if MODE == "vuln" else FIXED
            lead = "  " if PRODUCT == "ultimate-maps-by-supsystic" else ""  # as the published readme
            return self._send(200, f"{lead}=== {TITLE} ===\nContributors: vendor\nStable tag: {version}\n", "text/plain")
        query = parse_qs(url.query)
        if PRODUCT == "ultimate-maps-by-supsystic" and url.path == "/wp-admin/admin-ajax.php" and query.get("pl") == ["ums"]:
            action = query.get("action", [""])[0]
            if action == "getListForTbl":
                return self._send(200, "You have no permissions to view this page")
            if MODE == "vuln" and action == "mapsControllerUms::getListForTbl":
                return self._send(200, LISTING)
            return self._send(400, "0")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
