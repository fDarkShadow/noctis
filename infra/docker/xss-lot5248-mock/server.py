#!/usr/bin/env python3
# Plugin readme files (Amelia, BizCalendar Web, Blue Triad EZAnalytics) and the Archivist pagination action.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5248_MODE", "patched") == "vuln"
PREFIX = os.environ.get("MOCK_PREFIX", "")
HOME_ONLY = os.environ.get("MOCK_HOME_ONLY") == "1"  # no readme, version on the home page assets
OTHER = os.environ.get("MOCK_OTHER") == "1"          # another product at the same paths
ECHO = os.environ.get("MOCK_ECHO") == "1"            # echoes the decoded address of any request
VERSION = os.environ.get("MOCK_VERSION")             # overrides the announced version
TITLE = os.environ.get("MOCK_TITLE")                 # overrides the readme title
TRUNK = os.environ.get("MOCK_TRUNK") == "1"          # "Stable tag: trunk" with a changelog

READMES = {
    "ameliabooking": ("Booking for Appointments and Events Calendar - Amelia", "1.0.98", "1.0.99"),
    "bizcalendar-web": ("BizCalendar Web", "1.1.0.24", "1.1.0.26"),
    "blue-triad-ezanalytics": ("Blue Triad EZAnalytics", "1.0", "1.1"),
}
AMELIA = READMES["ameliabooking"][1 if VULN else 2]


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

    def do_GET(self):
        url = urlsplit(self.path)
        if ECHO:
            return self._send(200, "<html><body>Not found: " + unquote(self.path) + "</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        for slug, (title, vuln, fixed) in READMES.items():
            if path == f"/wp-content/plugins/{slug}/readme.txt" and not HOME_ONLY:
                if OTHER:
                    title = "Another Plugin"
                version = VERSION or (vuln if VULN else fixed)
                tag = f"trunk\n\n== Changelog ==\n= {version} =\n* Fixes\n= 1.0 =" if TRUNK else version
                return self._send(200, f"=== {TITLE or title} ===\nStable tag: {tag}\n", "text/plain")
        if path == "/" and HOME_ONLY:
            return self._send(200, "<html><head>"
                              f"<script src='/wp-content/plugins/ameliabooking/public/js/frontend/amelia-booking.js?ver={AMELIA}'></script>"
                              "<script src='/wp-content/plugins/ameliabooking/public/js/vendor/swiper.js?ver=1.0.1'></script>"
                              "</head></html>")
        if path == "/wp-admin/admin-ajax.php":
            query = parse_qs(url.query)
            if query.get("action") != ["archivist_paginate"] or OTHER:
                return self._send(400, "0")
            name = query.get("shortcode_attributes[template]", [""])[0]
            if not VULN:
                name = html.escape(name)
            return self._send(200, f'<div>Archivist Error: Unknown template "{name}"</div>')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
