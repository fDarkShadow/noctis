#!/usr/bin/env python3
"""Zombify, The Grid, Modular DS and the Link Factory backdoor.

LOT_PRODUCT: zombify | grid | modular | linkfactory
LOT_MODE:    vuln | patched | older (release before the affected range) | other (no such plugin)
             | asset (version only in a home page asset) | libs (only bundled libraries carry a version)
             | plain (Link Factory on plain permalinks)
             | catchall (same JSON document on every URL) | previous (Modular DS 2.5.1)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "zombify")
MODE = os.environ.get("LOT_MODE", "patched")

# slug, readme title, affected release, fixed release, asset
PLUGINS = {
    "zombify": ("zombify", "Zombify", "1.7.7", "1.7.8", "assets/js/zombify-main.js"),
    "grid": ("the-grid", "The Grid", "2.8.1", "2.8.2", "frontend/assets/js/the-grid.min.js"),
    "modular": ("modular-connector", "Modular DS: Monitor, update, and backup multiple websites", "2.5.2", "2.6.0", ""),
}
HEALTH = '{"status":"ok","version":"1.0.0","protocolVersion":1}'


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

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "linkfactory":
            if MODE == "other":
                return self._send(200, '{"status":"ok","version":"2.0"}', "application/json")
            if MODE == "catchall":
                return self._send(200, HEALTH, "application/json")
            route = parse_qs(url.query).get("rest_route", [""])[0] if MODE == "plain" else url.path
            prefix = "" if MODE == "plain" else "/wp-json"
            if MODE in ("vuln", "plain") and route == prefix + "/link-factory/v1/health":
                return self._send(200, HEALTH, "application/json")
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        slug, title, old, new, asset = PLUGINS[PRODUCT]
        version = new if MODE == "patched" else "2.5.1" if MODE == "older" else old
        if MODE == "previous":
            version = "2.5.1"
        base = "/wp-content/plugins/%s/" % slug
        if url.path == "/":
            if MODE == "other":
                return self._send(200, '<script src="/wp-content/plugins/other/a.js?ver=1.0"></script>')
            # bundled libraries, listed before the plugin's own file
            lib = '<script src="%slib/swiper.min.js?ver=1.2.0"></script>' % base
            lib += '<script src="%sassets/js/sticky-sidebar.min.js?ver=1.7.1"></script>' % base
            own = "" if MODE == "libs" or not asset else '<script src="%s%s?ver=%s"></script>' % (base, asset, version)
            return self._send(200, "<html><head>%s%s</head></html>" % (lib, own))
        if url.path == base + "readme.txt" and MODE in ("vuln", "patched", "older", "previous"):
            return self._send(200, "=== %s ===\r\nStable tag: %s\r\n" % (title, version), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
