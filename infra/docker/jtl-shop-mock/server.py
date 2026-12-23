#!/usr/bin/env python3
"""JTL Shop home page: NOVA asset links carry the template version.

JTL_MODE:    vuln | patched
JTL_VARIANT: "" | minified (use_minify on) | shared (version shared with a fixed release) | child (child template) | other (not JTL)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("JTL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("JTL_VARIANT", "")
VERSION = "1.5.0" if VULN else "1.7.1"
if VARIANT == "shared":
    VERSION = "1.5.1"


def home():
    if VARIANT == "other":
        return '<html><link rel="stylesheet" href="/templates/other/style.css?v=1.5.0"></html>'
    jquery = '<script src="/templates/NOVA/js/jquery-3.7.1.min.js"></script>'
    if VARIANT == "minified":
        return '<html>%s<script defer src="/asset/jtl3.js?v=%s"></script></html>' % (jquery, VERSION)
    if VARIANT == "child":
        # a child template stamps its own version on every asset
        return '<html>%s<link rel="stylesheet" href="/templates/NOVA/themes/clear/clear.css?v=1.0.0"></html>' % jquery
    return '<html>%s<link rel="preload" href="/templates/NOVA/themes/clear/clear.css?v=%s" as="style"></html>' % (jquery, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/"
        data = (home() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
