#!/usr/bin/env python3
"""Mock for CVE-2025-2101 (Edumall), 2105 (Jupiter X Core), 2270 (Countdown & Clock) and 25246 (NETGEAR XR).

LOT2139_PRODUCT picks the product, LOT2139_MODE vuln|patched, LOT2139_VARIANT another behaviour.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT2139_PRODUCT", "")
VULN = os.environ.get("LOT2139_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2139_VARIANT", "")
FORM = '<input type="checkbox" id="ycd-countdown-enable-floating-countdown" name="x" '
RAVEN = "/wp-content/plugins/jupiterx-core/includes/extensions/raven/assets/"
READMES = {
    # slug, title, stable tag and changelog head (vulnerable), stable tag and changelog head (fixed)
    "jupiterx": ("jupiterx-core", "Jupiter X Core", ("4.8.11", "4.8.11"), ("4.8.12", "4.8.12")),
    # The fixed 3.0.5 release still announces "Stable tag: 2.7.8".
    "countdown": ("countdown-builder", "Countdown, Coming Soon, Maintenance - Countdown & Clock",
                  ("2.8.9.1", "2.8.9.1"), ("2.7.8", "3.0.5")),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT in READMES:
            slug, name, old, new = READMES[PRODUCT]
            if VARIANT == "other":
                name = "Another Plugin"
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug and VARIANT not in ("noreadme", "libs"):
                stable, head = old if VULN else new
                return self._send(200, "=== %s ===\r\nStable tag: %s\r\n\r\n== Changelog ==\r\n= %s =\r\n* Fixes\r\n"
                                  % (name, stable, head), "text/plain")
        if PRODUCT == "jupiterx" and url.path == "/":
            version = "4.8.11" if VULN else "4.8.12"
            page = '<link href="%slib/video-mejs/css/speed.min.css?ver=2.6.3">' % RAVEN
            if VARIANT == "noreadme":
                page += '<link href="%scss/frontend.min.css?ver=%s">' % (RAVEN, version)
            return self._send(200, page)
        if PRODUCT == "countdown" and url.path == "/":
            view = parse_qs(url.query).get("ycd_type", [""])[0]
            floating = view.endswith("/assets/views/metaboxes/floating")
            if VARIANT == "echo":
                return self._send(200, FORM)
            if VULN and floating and VARIANT != "noview":
                return self._send(500, FORM + "<p>There has been a critical error on this website.</p>")
            return self._send(200, "<p>Home</p>")
        if PRODUCT == "edumall":
            theme = "Twenty Twenty" if VARIANT == "other" else "EduMall"
            if url.path == "/":
                return self._send(200, '<link href="/wp-content/themes/edumall/style.min.css?ver=6.7">'
                                  if VARIANT != "inactive" else "<p>School</p>")
            if url.path == "/wp-content/themes/edumall/style.css":
                return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (theme, "4.2.4" if VULN else "4.2.5"),
                                  "text/css")
        if PRODUCT.startswith("XR") and url.path == "/currentsetting.htm":
            firmware = {"XR1000": ("1.0.0.72_1.0.64", "1.0.0.74_1.0.66"),
                        "XR1000v2": ("1.1.0.18_1.0.10", "1.1.0.22_1.0.12"),
                        "XR500": ("2.3.2.130", "2.3.2.134")}[PRODUCT][0 if VULN else 1]
            model = "R7000" if VARIANT == "other" else PRODUCT
            return self._send(200, "Firmware=V%s\r\nRegionTag=%s_WW\r\nRegion=ww\r\nModel=%s\r\n"
                              "InternetConnectionStatus=Up\r\n" % (firmware, model, model))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
