#!/usr/bin/env python3
"""WordPress public files and admin-ajax.php for CVE-2024-33919, 33931, 33944 and 34799.

PRODUCT: rometheme, jwplayer, aweber, bookingpress or other (unrelated site).
VERSION: release announced.
MODE: "" (handler follows the version), blocked (admin-ajax.php answers 403), inactive (files present, no handler),
catchall (every AJAX action answers like the probed one), changelog (changelog.txt instead of readme.txt).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "other")
VERSION = os.environ.get("VERSION", "")
MODE = os.environ.get("MODE", "")

PLUGINS = {
    "rometheme": ("rometheme-for-elementor", "RomethemeKit For Elementor"),
    "jwplayer": ("jw-player-7-for-wp", "JW Player for WordPress"),
    "aweber": ("woocommerce-aweber-newsletter-subscription", "WooCommerce AWeber Newsletter Subscription"),
    "bookingpress": ("bookingpress-appointment-booking", "BookingPress - Appointment Booking Calendar Plugin"),
}
# action -> (first fixed release, body the handler answers with)
ACTIONS = {
    "rometheme": ("rkitRemoveNotice", (1, 4, 2), "0"),
    "jwplayer": ("ads-var", (2, 3, 4), ""),
}


def release():
    return tuple(int(p) for p in VERSION.split(".")) if VERSION else (0,)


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
        path = urlsplit(self.path).path
        plugin = PLUGINS.get(PRODUCT)
        # releases before 1.1.1 are titled "Rometheme For Elementor"
        if PRODUCT == "rometheme" and release() < (1, 1, 1):
            plugin = (plugin[0], "Rometheme For Elementor")
        if plugin:
            base = f"/wp-content/plugins/{plugin[0]}/"
            if MODE != "changelog" and path == base + "readme.txt":
                # JW Player up to 2.3.3 ships no "Stable tag:" line
                tag = "Version" if PRODUCT == "jwplayer" and release() < (2, 3, 4) else "Stable tag"
                return self._send(200, f"=== {plugin[1]} ===\n{tag}: {VERSION}\n", "text/plain")
            if MODE == "changelog" and path == base + "changelog.txt":
                return self._send(
                    200, f"*** {plugin[1]} Changelog ***\n\n2024.01.15 - version {VERSION}\n * Fix\n", "text/plain")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        handler = ACTIONS.get(PRODUCT)
        if MODE == "catchall" and handler:
            return self._send(200, handler[2])
        action = form.get("action", [""])[0]
        if handler and MODE != "inactive" and action == handler[0] and release() < handler[1] and not (
                PRODUCT == "rometheme" and release() < (1, 1, 0)):
            return self._send(200, handler[2])
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
