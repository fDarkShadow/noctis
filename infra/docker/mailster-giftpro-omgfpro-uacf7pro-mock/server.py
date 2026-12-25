#!/usr/bin/env python3
"""Versions announced by four WordPress plugins (CVE-2026-111832, -45444, -57700, -152461).

PLUGINVER_MODE
  vuln     readme.txt and home-page assets announce an affected release
  patched  they announce a fixed release
  asset    affected release announced by the home-page asset only (no readme.txt)
  libs     the plugin folders only serve a bundled library on the home page, no readme.txt
  other    no plugin at all
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PLUGINVER_MODE", "patched")
PLUGINS = {  # slug: (readme title, affected, fixed)
    "wp-mailster": ("WP Mailster", "1.9.1.0", "1.9.2.0"),
    "giftware": ("Gift Cards For WooCommerce Pro", "4.2.6", "4.2.7"),
    "host-google-fonts-pro": ("OMGF Pro", "5.2.6", "5.2.7"),
    "ultimate-addons-for-contact-form-7-pro": ("Ultra Addons for Contact Form 7 Pro", "1.8.25", "1.8.26"),
}


def home():
    head = ('<meta name="generator" content="WordPress 6.8" />'
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>')
    for slug, (_, bad, good) in PLUGINS.items():
        if MODE == "libs":
            head += '<script src="/wp-content/plugins/%s/assets/js/select2.min.js?ver=4.0.13"></script>' % slug
        else:
            v = good if MODE == "patched" else bad
            head += '<script src="/wp-content/plugins/%s/assets/js/public.js?ver=%s"></script>' % (slug, v)
    return "<html><head>%s</head><body></body></html>" % head


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            return self._send(200, "<html><body>hello</body></html>") if path == "/" else self._send(404, "not found")
        if path == "/":
            return self._send(200, home())
        for slug, (name, bad, good) in PLUGINS.items():
            if path == "/wp-content/plugins/%s/readme.txt" % slug and MODE in ("vuln", "patched"):
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, bad if MODE == "vuln" else good), "text/plain")
        self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
