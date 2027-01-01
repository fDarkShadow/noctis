#!/usr/bin/env python3
# WordPress mock for five 2025 checks: Booking and Rental Manager, Eduma, Spotlight premium, ActiveDEMAND, Slazzer.
# LOT_MODE: vuln | patched (image). PRODUCT: brm | eduma | spotlight | activedemand | slazzer | other.
# MODE: versiononly (readme only, no AJAX action), assets (Spotlight: no readme, version on the home page),
#       noreadme (actions only), newer (Slazzer: actions open, readme announces 3.15), catchall (every URL answers
#       the same page echoing the request).
# AJAX replies copy what a real WordPress gives with each plugin release.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
MODE = os.environ.get("MODE", "")

# (version announced by the vulnerable build, by the fixed one)
VERSIONS = {"brm": ("2.2.2", "2.2.2"), "eduma": ("5.6.4", "5.6.5"), "spotlight": ("1.7.1", "1.7.2"),
            "activedemand": ("0.2.46", "0.2.47"), "slazzer": ("3.14", "3.15")}
PLUGINS = {"brm": ("booking-and-rental-manager-for-woocommerce",
                   "Booking and Rental Manager for Bike | Car | Resort | Appointment | Dress | Equipment"),
           "spotlight": ("spotlight-social-photo-feeds-premium", "Spotlight Social Feeds - Block, Shortcode, and Widget"),
           "activedemand": ("activedemand", "ActiveDEMAND"),
           "slazzer": ("slazzer-background-changer", "Slazzer Background Changer")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _version(self):
        old, fixed = VERSIONS[PRODUCT]
        if MODE == "newer":
            return "3.15"
        return old if VULN else fixed

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, "<html>You asked for %s</html>" % html.escape(self.path, quote=False))
        if PRODUCT == "eduma" and path == "/wp-content/themes/eduma/style.css":
            return self._send(200, "/*\nTheme Name: Eduma\nAuthor: ThimPress\nVersion: %s\n*/\n" % self._version(), "text/css")
        if PRODUCT in PLUGINS:
            slug, name = PLUGINS[PRODUCT]
            if path == "/wp-content/plugins/%s/readme.txt" % slug and MODE not in ("noreadme", "assets"):
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, self._version()), "text/plain")
            if path == "/" and MODE == "assets":
                return self._send(200, '<html><script src="/wp-content/plugins/%s/ui/dist/front-app.js?ver=%s">'
                                       "</script></html>" % (slug, self._version()))
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "catchall":
            return self._send(200, "<html>You asked for %s</html>" % html.escape(self.path, quote=False))
        if url.path != "/wp-admin/admin-ajax.php" or PRODUCT == "other":
            return self._send(404, "Not found")
        f = parse_qs(body)
        action = f.get("action", [""])[0]
        active = MODE != "versiononly"
        if PRODUCT == "brm" and active and action == "rbfw_faq_delete_item" and f.get("rbfw_faq_postID") == ["0"]:
            if VULN:
                return self._send(200, '{"success":true,"data":{"message":"Data not inserted","html":""}}',
                                  "application/json; charset=UTF-8")
            return self._send(200, "")  # 2.2.9 stops without a valid token
        if (PRODUCT == "activedemand" and active and VULN and action == "activedemand_access_rules_save"
                and f.get("method") == ["get_url_object_key"]):
            return self._send(200, "[]")
        if PRODUCT == "slazzer" and active and (VULN or MODE == "newer") and action == "slazzer_save_settings":
            return self._send(200, "null")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
