#!/usr/bin/env python3
"""Version markers of Optimole (CVE-2026-124969) and Give - Peer-to-Peer (CVE-2026-82568/82663).

LOT241_APP:     optimole | give
LOT241_MODE:    vuln | patched | other (same paths, another plugin)
LOT241_VERSION: overrides the announced version
LOT241_TITLE:   overrides the readme title line
LOT241_VARIANT: "" (readme) | assets (no readme, asset on the home page) | libs (no readme, bundled library only)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

APP = os.environ.get("LOT241_APP", "optimole")
MODE = os.environ.get("LOT241_MODE") or os.environ.get("LOT241_BUILD", "patched")
VARIANT = os.environ.get("LOT241_VARIANT", "")

# app -> (slug, readme head, affected version, fixed version)
APPS = {
    "optimole": ("optimole-wp", "=== Optimole - Optimize Images ===\n", "4.2.19", "4.2.20"),
    "give": ("give-peer-to-peer", "=== Give - Peer-to-Peer ===\n", "2.9.3", "2.9.6"),
}
SLUG, HEAD, VULN, FIXED = APPS[APP]
VERSION = os.environ.get("LOT241_VERSION") or (FIXED if MODE == "patched" else VULN)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        base = "/wp-content/plugins/%s/" % SLUG
        if path == base + "readme.txt" and not VARIANT:
            title = os.environ.get("LOT241_TITLE")
            head = "=== Another Plugin ===\n" if MODE == "other" else "=== %s ===\n" % title if title else HEAD
            return self.reply(200, "%sStable tag: %s\n" % (head, VERSION), "text/plain")
        if path == "/":
            tags = ['<meta name="generator" content="WordPress 6.6.2">']
            if VARIANT == "assets" and MODE != "other":
                tags.append('<script src="%spublic/js/app.js?ver=6.6.2"></script>' % base)
                tags.append('<link rel="stylesheet" href="%spublic/css/app.css?ver=%s">' % (base, VERSION))
            if VARIANT == "libs":
                tags.append('<script src="%sassets/flatpickr.min.js?ver=2.1.0"></script>' % base)
                tags.append('<script src="%svendor/swiper/swiper.min.js?ver=2.1.0"></script>' % base)
            return self.reply(200, "<!DOCTYPE html><html><head>%s</head><body></body></html>" % "".join(tags))
        return self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
