#!/usr/bin/env python3
"""RealChar, Quiz Maker, Ultimate Video Player, All-in-One WP Migration and LibreChat.

LOT_PRODUCT: realchar | quiz | uvp | aio | librechat
LOT_MODE:    vuln | patched | other (no such product) | asset (version only in a home page asset)
             | libs (only bundled libraries carry a version)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "realchar")
MODE = os.environ.get("LOT_MODE", "patched")

# slug, readme title, affected release, fixed release, asset
PLUGINS = {
    "quiz": ("quiz-maker", "Quiz Maker", "21.8.0", "21.8.0.100", "public/js/quiz-maker-public.js"),
    "uvp": ("fwduvp", "Ultimate Video Player", "10.0", "10.1", "js/FWDUVPlayer.js"),
    "aio": ("all-in-one-wp-migration", "All-in-One WP Migration and Backup", "7.89", "7.90", "lib/view/assets/javascript/backups.min.js"),
}
CONFIG = {"appTitle": "LibreChat", "serverDomain": "http://localhost:3080", "registrationEnabled": True}
PAGE = '<!DOCTYPE html><html lang="en-US"><head><title>%s</title></head><body></body></html>'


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
        path = urlsplit(self.path).path
        if PRODUCT == "realchar":
            if path != "/status":
                return self._send(404, '{"detail":"Not Found"}', "application/json")
            message = "RealChar is running smoothly!" if MODE == "vuln" else "Service is running"
            return self._send(200, json.dumps({"status": "ok", "message": message}, separators=(",", ":")),
                              "application/json")
        if PRODUCT == "librechat":
            if path == "/api/config":
                if MODE == "other":
                    return self._send(200, '{"appTitle":"Chat"}', "application/json")
                return self._send(200, json.dumps(CONFIG), "application/json")
            headers = ()
            if MODE == "patched":
                headers = (("Cache-Control", "no-cache, no-store, must-revalidate"), ("Pragma", "no-cache"),
                           ("Expires", "0"))
            return self._send(200, PAGE % ("Chat" if MODE == "other" else "LibreChat"), headers=headers)
        slug, title, old, new, asset = PLUGINS[PRODUCT]
        version = new if MODE == "patched" else old
        base = "/wp-content/plugins/%s/" % slug
        if path == "/":
            if MODE == "other":
                return self._send(200, '<script src="/wp-content/plugins/other/a.js?ver=1.0"></script>')
            lib = '<script src="%slib/swiper.min.js?ver=8.4.5"></script>' % base
            own = "" if MODE == "libs" else '<script src="%s%s?ver=%s"></script>' % (base, asset, version)
            return self._send(200, "<html><head>%s%s</head></html>" % (lib, own))
        if path == base + "readme.txt" and MODE in ("vuln", "patched"):
            return self._send(200, "=== %s ===\r\nStable tag: %s\r\n" % (title, version), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
