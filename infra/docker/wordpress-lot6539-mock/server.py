#!/usr/bin/env python3
"""WordPress pages for CVE-2025-6003, 59582, 60092, 60100 and 60119.

PRODUCT: alm, dm, sso, sso-free (paid edition in the free folder), xstore, coschedule or other.
VERSION: release announced. PREFIX: WordPress sub-directory. README: "off" hides readme.txt.
AJAX (coschedule): old (reply of the 2.x releases), open (default of the vuln image), denied (default of the patched image), redirect, off, blocked.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6539_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
VERSION = os.environ.get("VERSION", "")
PREFIX = os.environ.get("PREFIX", "")
README = os.environ.get("README", "on")
AJAX = os.environ.get("AJAX", "open" if VULN else "denied")

PLUGINS = {
    "alm": ("ajax-load-more", "README.txt", "Ajax Load More - Infinite Scroll"),
    "dm": ("download-manager", "readme.txt", "Download Manager"),
    "sso": ("miniorange-oauth-oidc-single-sign-on", "readme.txt", "WordPress Single Sign-On (SSO)"),
    "sso-free": ("miniorange-login-with-eve-online-google-facebook", "readme.txt", "OAuth Single Sign On - SSO (OAuth Client)"),
    "coschedule": ("coschedule-by-todaymade", "readme.txt", "CoSchedule"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        plugin = PLUGINS.get(PRODUCT)
        if plugin and README == "on" and path == f"/wp-content/plugins/{plugin[0]}/{plugin[1]}":
            return self._send(200, f"=== {plugin[2]} ===\nStable tag: {VERSION}\n\nDescription.\n", "text/plain")
        if PRODUCT == "xstore" and path == "/wp-content/themes/xstore/style.css":
            return self._send(200, f"/*\nTheme Name: XStore\nVersion: {VERSION}\n*/\n", "text/css")
        if path == "/wp-admin/admin-ajax.php":
            action = parse_qs(url.query).get("action", [""])[0]
            if PRODUCT != "coschedule" or action != "tm_aj_get_bloginfo" or AJAX == "off":
                return self._send(400, "0")
            if AJAX == "old":
                return self._send(200, f'{{"name":"Lab","wpurl":"http://127.0.0.1","plugin_version":"{VERSION}","plugin_build":40}}', "application/json")
            if AJAX == "open":
                return self._send(200, f'{{"name":"Lab","wpurl":"http://127.0.0.1","is_connected":true,"plugin_version":"{VERSION}","plugin_build":101,"is_wp_vip":false}}', "application/json")
            if AJAX == "denied":
                return self._send(200, "Exception: Access Denied.", "text/plain")
            if AJAX == "redirect":
                return self._send(302, "", headers=[("Location", PREFIX + "/wp-admin/admin.php?page=tm_coschedule_setup")])
            return self._send(403, "Forbidden")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
