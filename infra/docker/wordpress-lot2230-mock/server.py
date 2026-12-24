#!/usr/bin/env python3
"""WordPress theme stylesheets, plugin readmes and asset versions.
APP_MODE: <vuln|patched|other|assets|assets-patched|libs>_<product>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("APP_MODE", "patched_photome").partition("_")

THEMES = {
    "musicplace": ("Theme Name: MusicPlace", "Author: ThemeREX", "1.6.9", "1.7"),
    "photome": ("Theme Name: PhotoMe", "Author: ThemeGoods", "5.6.11", "5.7"),
    "prestige": ("Theme Name: Prestige", "Author: Jthemes", "1.4", "1.4.1"),
}
PLUGINS = {
    "mobile": ("registration-login-with-mobile-phone-number", "Registration & Login with Mobile Phone Number", "1.3.1", "1.3.2"),
    "workreap": ("workreap_core", "Workreap Core", "3.4.1", "3.4.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if PRODUCT in THEMES:
            name, author, old, new = THEMES[PRODUCT]
            if path == "/wp-content/themes/%s/style.css" % PRODUCT:
                if MODE == "other":
                    name, author = "Theme Name: Other Theme", "Author: Somebody"
                version = new if MODE == "patched" else old
                return self._send(200, "/*\n%s\n%s\nVersion: %s\n*/\n" % (name, author, version), "text/css")
        else:
            slug, name, old, new = PLUGINS[PRODUCT]
            if path == "/wp-content/plugins/%s/readme.txt" % slug and MODE in ("vuln", "patched", "other"):
                if MODE == "other":
                    name = "Another Plugin"
                version = new if MODE == "patched" else old
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
            if path == "/" and MODE in ("assets", "assets-patched", "libs"):
                version = new if MODE == "assets-patched" else old
                asset = "libs/slider/workreap.min.js" if MODE == "libs" else "public/js/workreap_core.js"
                return self._send(200, '<html><head><script src="/wp-includes/js/jquery.js?ver=6.8"></script>'
                                  '<script src="/wp-content/plugins/%s/%s?ver=%s"></script></head></html>' % (slug, asset, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
