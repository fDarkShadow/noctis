#!/usr/bin/env python3
"""WordPress plugins of CVE 2025 lot 2142 (readme.txt and the BerqWP cache route).

LOT2142_PRODUCT: sureforms | extensions-for-cf7 | searchpro
LOT2142_MODE:    vuln (last affected version) | patched (first fixed version)
LOT2142_VARIANT: "" | other (another plugin at the same path) | licensed (BerqWP with a key) |
                 catchall (any POST answers 200 with an empty body)
LOT2142_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT2142_PRODUCT", "sureforms")
VULN = os.environ.get("LOT2142_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2142_VARIANT", "")
PREFIX = os.environ.get("LOT2142_PREFIX", "")
EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"

# product -> (readme title, last affected, first fixed)
PLUGINS = {
    "sureforms": ("SureForms \u2013 Drag and Drop Form Builder for WordPress", "1.7.3", "1.7.4"),
    "extensions-for-cf7": ("Extensions For CF7 (Contact form 7 Database, Conditional Fields and Redirection)",
                           "3.2.8", "3.2.9"),
    "searchpro": ("BerqWP - Automated All-In-One Page Speed Optimization", "2.2.42", "2.2.44"),
}
TITLE, LAST, FIXED = PLUGINS[PRODUCT]
if VARIANT == "other":
    TITLE = "Another Plugin"
README = "=== %s ===\nContributors: example\nStable tag: %s\nLicense: GPLv2\n" % (TITLE, LAST if VULN else FIXED)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(200, README, "text/plain; charset=UTF-8")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if VARIANT == "catchall":
            return self._send(200, "")
        url = urlsplit(self.path)
        if (PRODUCT != "searchpro" or url.path != PREFIX + "/" or not VULN
                or url.query != "rest_route=/optifer/v1/store-javascript-cache"):
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}')
        given = json.loads(raw or b"{}").get("license_key_hash")
        if VARIANT == "licensed" or given != EMPTY_MD5:
            return self._send(403, '{"code":"rest_invalid_nonce","message":"Invalid license key","data":{"status":403}}')
        return self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
