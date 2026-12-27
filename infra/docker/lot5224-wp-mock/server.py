#!/usr/bin/env python3
"""WordPress plugin readme mock for CVE 2024 lot 5224: WP_PRODUCT picks the plugin, WP_MODE vuln|patched."""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve   # provided by noctis/py-mock-base

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")

# product -> (slug, readme file, readme title, vulnerable version, fixed version, stable tag is "trunk")
PLUGINS = {
    "powerpacklite": ("powerpack-addon-for-beaver-builder", "readme.txt", "PowerPack Lite for Beaver Builder",
                      "1.3.0.5", "1.3.1", True),
    "simplevideo": ("simple-video-management-system", "readme.txt", "Simple Video Management System",
                    "1.0.3", "1.0.5", True),
    "cardgate": ("cardgate", "readme.txt", "CardGate Payments for WooCommerce", "3.2.1", "3.2.2", False),
    "wpspf": ("wp-service-payment-form-with-authorizenet", "readme.txt",
              "WP Service Payment Form With Authorize.net", "2.6.3", "2.6.4", False),
    "endpoints": ("custom-wp-rest-api", "README.txt", "Ultimate Endpoints With Rest Api", "2.2.2", "2.2.4", False),
}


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
        path = urllib.parse.urlsplit(self.path).path
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, name, title, old, new, trunk = PLUGINS[PRODUCT]
        if path != f"/wp-content/plugins/{slug}/{name}":
            return self._send(404, "Not found")
        version = old if VULN else new
        if VARIANT == "other":
            title = "Another Plugin"
        tag = "trunk" if trunk else version
        head = ""
        if VULN and PRODUCT == "endpoints" and VARIANT != "other":
            # releases up to 2.2.2 ship the readme template; their changelog stops at 2.2.1
            title, tag, version, head = "Plugin Name", "4.3", "2.2.1", "Contributors: dipankarpal212\n"
        if VULN and VARIANT == "placeholder":
            tag = "4.3"  # WP Service Payment Form 1.0.0 to 2.6.0
        log = f"= {version} - June 24, 2024 =\n* Changes\n\n= 1.0.0 =\n* First release\n"
        return self._send(200, f"=== {title} ===\n{head}Stable tag: {tag}\n\n== Changelog ==\n\n{log}", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
