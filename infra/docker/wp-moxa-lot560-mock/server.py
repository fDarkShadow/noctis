#!/usr/bin/env python3
"""Mock of the 2026 CVE lot 560.

LOT560_PRODUCT: rtmedia | moxa
LOT560_MODE:    vuln | patched
LOT560_VARIANT: "" | other (another product on the same path) | catchall (same page for every path)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT560_PRODUCT", "rtmedia")
VULN = os.environ.get("LOT560_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT560_VARIANT", "")


def moxa_page():
    # the advisory lists EDS-510E; EDS-305 is an unmanaged series that it does not list
    model = "EDS-510E-3GTXSFP" if VULN else "EDS-305"
    return "<html><body><input name=MasterLEDName value='%s'></body></html>" % model


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if PRODUCT == "rtmedia" and path == "/wp-content/plugins/buddypress-media/readme.txt":
            name = "Another Plugin" if VARIANT == "other" else "rtMedia for WordPress, BuddyPress and bbPress"
            version = "4.7.17" if VULN else "4.7.18"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
        if PRODUCT == "moxa" and (path == "/auth/led_auth.asp" or VARIANT == "catchall"):
            if VARIANT == "other":
                return self._send(200, "<html><body>EDS-510E datasheet</body></html>")
            return self._send(200, moxa_page())
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
