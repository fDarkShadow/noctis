#!/usr/bin/env python3
"""URL Shortener | Conversion Tracking plugin (CVE-2024-13868). URLSHORT_MODE vuln|patched; URLSHORT_BLOCKED=1:
direct PHP access refused (readme test only); URLSHORT_OTHER=1: another plugin's readme and no page."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("URLSHORT_MODE", "patched") == "vuln"
BLOCKED = os.environ.get("URLSHORT_BLOCKED") == "1"
OTHER = os.environ.get("URLSHORT_OTHER") == "1"
DIR = "/wp-content/plugins/easy-broken-link-checker/"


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
        if url.path == DIR + "readme.txt":
            name = "Some Other Plugin" if OTHER else "URL Shortener | Conversion Tracking  | AB Testing  | WooCommerce"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "4.3" if VULN else "9.0.3"), "text/plain")
        elif url.path == DIR + "checker-options-page-view.php" and not OTHER:
            if BLOCKED:
                self._send(403, "Forbidden")
                return
            tab = parse_qs(url.query).get("eblc_tab", [""])[0]
            if not VULN:
                tab = html.escape(tab)
            self._send(200, '<form><input type="hidden" name="eblc_tab" value="%s"></form>' % tab)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
