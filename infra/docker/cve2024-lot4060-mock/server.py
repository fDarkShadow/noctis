#!/usr/bin/env python3
"""Mock for noctis CVE 2024 lot 4060 (BookingPress, WPCOM Member, Jupiter X Core, SECOM Dr.ID)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT4060_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT4060_PRODUCT", "")
VARIANT = os.environ.get("LOT4060_VARIANT", "")  # other, noreadme, libs
VERSION = os.environ.get("LOT4060_VERSION", "")

# product -> (plugin slug, readme title, vulnerable version, fixed version)
WP = {
    "bookingpress": ("bookingpress-appointment-booking",
                     "Appointment Booking Calendar Plugin and Scheduling Plugin - BookingPress", "1.1.7", "1.1.8"),
    "wpcom": ("wpcom-member", "WPCOM Member", "1.5.2.1", "1.5.3"),
    "jupiterx": ("jupiterx-core", "Jupiter X Core", "4.6.5", "4.6.6"),
}
CSS = "/wp-content/plugins/jupiterx-core/includes/extensions/raven/assets/css/frontend.min.css"
LIB = "/wp-content/plugins/jupiterx-core/lib/assets/dist/css/swiper.min.css"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if PRODUCT == "drid":
            self.drid(path)
            return
        slug, title, vuln, fixed = WP[PRODUCT]
        version = VERSION or (vuln if VULN else fixed)
        if VARIANT == "other":
            slug, title = "other-plugin", "Other Plugin"
        if path == "/wp-content/plugins/%s/readme.txt" % slug and VARIANT not in ("noreadme", "libs"):
            self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (title, version))
        elif path == "/":
            links = [LIB + "?ver=4.5.0"]
            if VARIANT == "noreadme":
                links.append(CSS + "?ver=" + version)
            self._send(200, "<html><head>%s</head><body>WordPress</body></html>"
                       % "".join('<link rel="stylesheet" href="%s" />' % x for x in links), "text/html")
        else:
            self._send(404, "Not found")

    def drid(self, path):
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/AT/AT/Default.aspx")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/AT/AT/Default.aspx":
            access, attend = ("3.6.0 20220609", "3.5.0.0.0.3_20240201") if VULN else ("3.6.3 20240829", "3.5.0.0.0.5_20240901")
            title = "Other Product" if VARIANT == "other" else "Dr.ID門禁考勤系統-登入畫面"
            self._send(200, "<html><head><title>%s</title></head><body><span>\u9580\u7981Ver: %s</span>"
                       " <span>\u8003\u52e4Ver: %s</span></body></html>" % (title, access, attend),
                       "text/html; charset=utf-8")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
