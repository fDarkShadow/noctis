#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# vuln: affected releases; patched: fixed releases; asset: affected releases seen on the home page only;
# asset_patched: fixed releases seen on the home page only; libs: home page with bundled library versions only; other: other plugins under the same folders.
MODE = os.environ.get("LOT6134_MODE", "patched")
FIXED = MODE in ("patched", "asset_patched")
PLUGINS = "/wp-content/plugins/"
ZOO = "=== Plugin Name ===\nContributors: ZooEffect\nTags: ZooEffect, 1plugin, jquery, gallery\nRequires at least: 2.0.2\n"
READMES = {
    "private-content": ("PrivateContent", "8.11.6" if FIXED else "8.11.5"),
    "acf-frontend-form-element": ("Frontend Admin by DynamiApps", "3.25.18" if FIXED else "3.25.17"),
    "sms-alert": ("SMS Alert Order Notifications - WooCommerce", "3.7.9" if FIXED else "3.7.8"),
    "accessibe": ("Web Accessibility By accessiBe", "2.6" if FIXED else "2.5"),
}


def home():
    sms = READMES["sms-alert"][1]
    pc = READMES["private-content"][1]
    if MODE == "libs":
        return ('<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.5">'
                '<script src="/wp-content/plugins/sms-alert/js/intlTelInput-jquery.min.js?ver=2.0"></script>'
                '<script src="/wp-content/plugins/private-content/js/vendors/select2.min.js?ver=4.0.3"></script>'
                '<link href="/wp-content/plugins/private-content/js/lightbox/style.css?ver=2.5">')
    return ('<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.5">'
            '<script src="/wp-content/plugins/sms-alert/js/otp-sms.min.js?ver=%s"></script>'
            '<script src="/wp-content/plugins/private-content/js/frontend.min.js?ver=%s"></script>'
            "<script>(function(){var s=document.createElement('script');e = document.body;"
            "s.src='https://acsbapp.com/apps/app/dist/js/app.js';s.setAttribute('data-source', 'WordPress');"
            "s.setAttribute('data-plugin-version', '%s');s.defer=true;}());</script>"
            % (sms, pc, READMES["accessibe"][1]))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            return self._send(200, "<p>Welcome</p>" if MODE == "other" else home())
        if path.startswith(PLUGINS) and path.endswith("/readme.txt") and MODE not in ("asset", "asset_patched", "libs"):
            slug = path[len(PLUGINS):-len("/readme.txt")]
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 1.0\n", "text/plain")
            if slug == "1-jquery-photo-gallery-slideshow-flash" and not FIXED:
                return self._send(200, ZOO, "text/plain")
            if slug in READMES:
                name, version = READMES[slug]
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
