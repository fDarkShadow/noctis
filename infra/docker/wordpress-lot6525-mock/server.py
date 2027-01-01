#!/usr/bin/env python3
"""WordPress with the Hestia theme (CVE-2025-53986) and the Motors plugin (CVE-2025-54691).

WP_MODE=vuln|patched picks the release. Variants:
  WP_HESTIA=x.y.z   announce another Hestia release
  WP_INACTIVE=1  the theme files are present but the home page uses another theme
  WP_AJAX=blocked   admin-ajax.php is refused with 403 (a firewall)
  WP_AJAX=catchall  admin-ajax.php answers 200 with an empty body to everything
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
AJAX = os.environ.get("WP_AJAX", "")
THEME = "twentytwentyfive" if os.environ.get("WP_INACTIVE") == "1" else "hestia"
HESTIA = os.environ.get("WP_HESTIA") or ("3.2.10" if VULN else "3.2.11")
MOTORS = "1.4.80" if VULN else "1.4.81"
PLUGIN = "/wp-content/plugins/motors-car-dealership-classified-listings/"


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
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, f'<link href="/wp-content/themes/{THEME}/style.css">'
                            f'<link href="{PLUGIN}assets/css/frontend/grid.css?ver={MOTORS}">')
        elif path == "/wp-content/themes/hestia/style.css":
            self._send(200, f"/*\nTheme Name:     Hestia\nVersion:        {HESTIA}\n*/\n", "text/css")
        elif path == PLUGIN + "readme.txt":
            self._send(200, f"=== Motors - Car Dealer, Classifieds & Listing ===\nStable tag: {MOTORS}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        action = parse_qs(self.rfile.read(length).decode()).get("action", [""])[0]
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif AJAX == "blocked":
            self._send(403, "Forbidden")
        elif AJAX == "catchall":
            self._send(200, "")
        elif VULN and action == "dismissed_notice_handler":
            self._send(200, "")
        elif VULN and action == "stm_sort_listings":
            self._send(200, '{"success":true,"data":{"listings_html":"<h4>No listings found.<\\/h4>",'
                            '"pagination_html":"","total_pages":0,"current_page":1,"show_more_button":false}}',
                       "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
