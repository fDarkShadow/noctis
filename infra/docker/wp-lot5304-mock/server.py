#!/usr/bin/env python3
"""WordPress plugin pages for CVE-2024-9937, -9938, -9951, -0685 and -11722.

WPL_PRODUCT: fraud-orders | bounce-handler | photo-album | ninja-forms | frontend-admin
WPL_MODE:    vuln (highest affected version) | patched (first later version)
WPL_VARIANT: "" | other (same path, another product)
             photo-album only: no-home (the home page prints no version, the readme announces an older affected
             release or, in patched mode, lags at 8.8.05.003) | lagging-readme (the home page prints the later
             version while the readme lags)
WPL_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# product -> (slug, readme title, highest affected version, first later version)
PRODUCTS = {
    "fraud-orders": ("woo-manage-fraud-orders", "Woo Manage Fraud Orders", "2.6.1", "2.6.2"),
    "bounce-handler": ("bounce-handler-mailpoet", "Bounce Handler MailPoet 3", "1.3.21", "1.3.22"),
    "photo-album": ("wp-photo-album-plus", "WP Photo Album Plus", "8.8.05.003", "8.8.06.001"),
    "ninja-forms": ("ninja-forms", "Ninja Forms Contact Form - The Drag and Drop Form Builder for WordPress",
                    "3.7.1", "3.7.2"),
    "frontend-admin": ("acf-frontend-form-element", "Frontend Admin by DynamiApps", "3.25.1", "3.25.2"),
}

PRODUCT = os.environ.get("WPL_PRODUCT", "ninja-forms")
SLUG, TITLE, AFFECTED, LATER = PRODUCTS[PRODUCT]
VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPL_VARIANT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")
if VARIANT == "other":
    TITLE = "Another Plugin"
VERSION = AFFECTED if VULN else LATER
README_VERSION = VERSION
if VARIANT == "lagging-readme" or (VARIANT == "no-home" and not VULN):
    README_VERSION = AFFECTED
elif VARIANT == "no-home":
    README_VERSION = "8.8.05.002"
README = "=== %s ===\nStable tag: %s\n" % (TITLE, README_VERSION)
HOME = "<html><head><title>Blog</title></head><body>\n"
if PRODUCT == "photo-album" and VARIANT not in ("no-home", "other"):
    HOME += '<script>\nvar wppaDebug = false,\n\twppaVersion = "%s",\n\twppaBackgroundColor = "";\n</script>\n' % VERSION
HOME += "</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        ctype, body = "text/plain", None
        if path == PREFIX + "/wp-content/plugins/" + SLUG + "/readme.txt":
            body = README
        elif path == PREFIX + "/":
            ctype, body = "text/html", HOME
        status = 200 if body is not None else 404
        data = (body if body is not None else "Not found").encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
