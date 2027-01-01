#!/usr/bin/env python3
"""WordPress plugin mock for lot 6474.

MOCK_CASE: ip2location | sharethis | chapa | xpro | payhere.
MOCK_MODE: vuln, patched, subdir (vulnerable WordPress installed under /wordpress), other (another plugin),
catchall (every URL gets the same reply), oldreadme (vulnerable release with the readme layout of older versions).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

CASE = os.environ.get("MOCK_CASE", "")
MODE = os.environ.get("MOCK_MODE", "patched")
GOOGLE = ("https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=urn%3Aietf%3Awg%3Aoauth%3A2.0"
          "%3Aoob&client_id=1-mock.apps.googleusercontent.com&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2F"
          "analytics.readonly&access_type=offline&approval_prompt=force")
SETTINGS = '{"ip2location_redirection_api_key":"MOCKKEY","ip2location_redirection_enabled":"1"}'
PLUGINS = {  # slug, first readme line, affected release, fixed release
    "xpro": ("xpro-elementor-addons", "=== Xpro Addons \u2014 140+ Widgets for Elementor ===", "1.5.0", "1.5.1"),
    "payhere": ("payhere-payment-gateway", "PayHere Payment Gateway Plugin for WooCommerce", "2.3.9", "2.4.0"),
}

OLD_READMES = {
    "xpro": "=== 130+ Widgets | Best Addons For Elementor - FREE ===\nVersion: 1.4.0\nContributors: Xpro\n"
            "Stable tag: trunk\n",
    "payhere": "=== Plugin Name ===\nContributors: payhere\nStable tag: 4.3\n\nPayHere Payment Gateway Plugin for "
               "WooCommerce\n\n== Changelog ==\n\n= 1.0.0 =\nInitial public release\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._handle(b"")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length") or 0)))

    def _handle(self, data):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "catchall":
            if CASE == "sharethis":
                return self._send(302, "", location=GOOGLE)
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "subdir":
            if not path.startswith("/wordpress/"):
                return self._send(404, "Not found")
            path = path[len("/wordpress"):]
        if MODE == "other":
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Hello Dolly ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(200, "<html><body>Welcome</body></html>")
        vuln = MODE in ("vuln", "subdir")
        if MODE == "oldreadme" and CASE in PLUGINS and path == f"/wp-content/plugins/{PLUGINS[CASE][0]}/readme.txt":
            return self._send(200, OLD_READMES[CASE], "text/plain")
        if CASE == "ip2location" and path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            if parse_qs(data.decode()).get("action") == ["download_ip2location_redirection_backup"]:
                return self._send(200, SETTINGS, "application/json") if vuln else self._send(200, "")
        if CASE == "sharethis" and path == "/wp-admin/admin-ajax.php":
            auth = query.get("ga_action") == ["ga_action_auth"]
            return self._send(400, "0", location=GOOGLE if vuln and auth else None)
        if CASE == "chapa" and path == "/" and query.get("wc-api") == ["chapa_proceed"]:
            name = "secret_key" if vuln else "public_key"
            return self._send(200, '<form id="waf_chapa_payment_form" method="POST" '
                                   'action="https://api.chapa.co/v1/woocommerce">\n'
                                   f'<input type="hidden" name="{name}" value="CHASECK-mock" />\n</form>\n')
        if CASE in PLUGINS:
            slug, title, old, new = PLUGINS[CASE]
            if path == f"/wp-content/plugins/{slug}/readme.txt":
                version = old if vuln else new
                return self._send(200, f"{title}\nContributors: mock\nStable tag: {version}\n\n"
                                       f"== Changelog ==\n\n= V {version} - 2026 =\n* fix\n", "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
