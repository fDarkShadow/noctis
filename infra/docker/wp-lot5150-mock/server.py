#!/usr/bin/env python3
"""WordPress pages for the lot 5150 tests (PRODUCT picks one).

PRODUCT: utsc, jobify, anps, bcn or other. BEHAVIOR: assets, assets-fixed, libs (no readme, plugin assets on the home
page); for bcn also rest-blocked (the REST API is blocked by the server), inactive (readme present, no route), refused (routes need a login) and catchall (every path
answers the booking list).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5150_MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
BEHAVIOR = os.environ.get("BEHAVIOR", "")

# product: (path, document, affected version, unaffected version)
FILES = {
    "utsc": ("/wp-content/plugins/ut-shortcodes/readme.txt",
             "=== Shortcodes by United Themes ===\nStable tag: %s\n", "5.1.6", "5.1.7"),
    "jobify": ("/wp-content/themes/jobify/style.css",
               "/*\nTheme Name: Jobify\nAuthor: Astoundify\nVersion: %s\n*/\n", "4.2.7", "4.2.8"),
    "anps": ("/wp-content/plugins/anps_theme_plugin/readme.txt",
             "=== Anps Theme plugin ===\nStable tag: %s\n", "1.1.1", "1.1.2"),
    "bcn": ("/wp-content/plugins/booking-calendar-and-notification/readme.txt",
            "=== Booking Calendar and Notification ===\nStable tag: %s\n", "4.0.3", "4.0.4"),
}

# asset path inside the plugin, and a bundled library that must not give a version
ASSETS = {
    "utsc": ("ut-shortcodes/css/ut-shortcodes.css", "ut-shortcodes/js/vendors/swiper.min.js"),
    "anps": ("anps_theme_plugin/js/anps-shortcodes.js", "anps_theme_plugin/js/vendors/anps.js"),
}

BOOKINGS = '{"bookings":[],"booking_ids":[]}'
NO_ROUTE = '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}'


def home():
    if not BEHAVIOR or PRODUCT not in ASSETS:
        return "<html><body>Just another WordPress site</body></html>"
    own, lib = ASSETS[PRODUCT]
    version = FILES[PRODUCT][3 if BEHAVIOR == "assets-fixed" else 2]
    page = '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.6.1">'
    page += '<script src="/wp-content/plugins/%s?ver=1.0.0"></script>' % lib
    page += '<script src="/wp-content/plugins/%s?ver=6.6.1"></script>' % own.replace(".css", ".min.css")
    if BEHAVIOR != "libs":
        page += '<script src="/wp-content/plugins/%s?ver=%s"></script>' % (own, version)
    return page


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        doc = FILES.get(PRODUCT)
        if PRODUCT == "bcn" and BEHAVIOR == "catchall":
            return self._send(200, BOOKINGS, "application/json")
        if route:
            if PRODUCT == "bcn" and BEHAVIOR == "rest-blocked":
                return self._send(403, "Forbidden", "text/html")
            if PRODUCT == "bcn" and VULN and BEHAVIOR == "" and route == "/wpcb/bookings":
                return self._send(200, BOOKINGS, "application/json")
            if PRODUCT == "bcn" and BEHAVIOR == "refused":
                return self._send(401, '{"code":"rest_forbidden"}', "application/json")
            if PRODUCT == "bcn" and not VULN and BEHAVIOR != "inactive" and route == "/wpcb/bookings":
                return self._send(401, '{"code":"rest_forbidden"}', "application/json")
            return self._send(404, NO_ROUTE, "application/json")
        if doc and url.path == doc[0] and BEHAVIOR in ("", "rest-blocked", "inactive", "refused"):
            return self._send(200, doc[1] % doc[2 if VULN else 3])
        if url.path == "/":
            return self._send(200, home(), "text/html")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
