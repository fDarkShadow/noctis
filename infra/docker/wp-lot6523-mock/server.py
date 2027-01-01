#!/usr/bin/env python3
"""WordPress sites for the lot 6523 checks.

LOT6523_PRODUCT picks hurrytimer, hidemsg, icount or constructor, LOT6523_MODE vuln or patched,
LOT6523_PREFIX a sub-directory install. LOT6523_VARIANT: noaction (the action is not registered),
assetonly (no readme), catchall (every path answers the same 200), other (another product).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT6523_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6523_PRODUCT", "")
PREFIX = os.environ.get("LOT6523_PREFIX", "")
VARIANT = os.environ.get("LOT6523_VARIANT", "")

PLUGINS = "/wp-content/plugins/"
# product: (title, vulnerable version, later version, readme name)
READMES = {
    "hurrytimer": ("HurryTimer - An Scarcity and Urgency Countdown Timer for WordPress & WooCommerce",
                   "2.13.1", "2.14.0", "README.txt"),
    "hidemsg": ("Contact Form - 7 : Hide Success Message", "1.1.4", "1.1.5", "readme.txt"),
    "icount": ("iCount Payment Gateway", "2.0.7", "2.1.2", "readme.txt"),
}
SLUGS = {"hurrytimer": "hurrytimer", "hidemsg": "contact-form-7-hide-success-message", "icount": "icount"}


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

    def _home(self, version):
        asset = ""
        if PRODUCT == "hurrytimer":
            asset = f'<script src="{PLUGINS}hurrytimer/assets/js/hurrytimer.js?ver={version}"></script>'
        elif PRODUCT == "hidemsg":
            asset = f'<link href="{PLUGINS}contact-form-7-hide-success-message/assets/css/admin_style.css?ver=6.8">'
        self._send(200, f"<html><head><title>Home</title>{asset}</head><body></body></html>")

    def do_GET(self):
        if VARIANT == "catchall":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if VARIANT == "other":
            return self._send(404, "Not found")
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if PRODUCT == "constructor":
            if path == "/wp-content/themes/constructor/style.css":
                version = "1.6.5" if VULN else "1.6.6"
                return self._send(200, "/*\nTheme Name: Constructor\nVersion: " + version
                                  + "\nAuthor: Anton Shevchuk\n*/\n", "text/css")
            return self._send(404, "Not found")
        if PRODUCT not in READMES:
            return self._send(404, "Not found")
        title, old, new, readme = READMES[PRODUCT]
        version = old if VULN else new
        if VARIANT != "assetonly" and path == PLUGINS + SLUGS[PRODUCT] + "/" + readme:
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n"
                                   f"= {version} =\n* Release.\n", "text/plain")
        if path == "/":
            return self._home(version)
        if path == "/wp-admin/admin-ajax.php":
            action = parse_qs(url.query).get("action", [""])[0]
            if VARIANT != "noaction":
                # 2.14.0 removed the HurryTimer action; the CF7 add-on never got a fix
                if PRODUCT == "hurrytimer" and VULN and action == "change_stock_status":
                    return self._send(403, "-1")
                if PRODUCT == "hidemsg" and VULN and action == "save_selected_option":
                    return self._send(200, "")
            return self._send(400, "0")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
