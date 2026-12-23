#!/usr/bin/env python3
"""readme.txt and home-page assets of two WordPress plugins (version tests).

WPP_PRODUCT: quizmaker | supportgenix
WPP_MODE:    vuln (last affected version) | patched
WPP_VARIANT: "" | assets (no readme.txt) | libs (only bundled libraries and core versions) | free | agency
WPP_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product -> (folder, readme title, affected version, fixed version)
PLUGINS = {
    "quizmaker": ("quiz-maker", "Quiz Maker", "8.8.6", "8.8.7"),
    "supportgenix": ("support-genix-lite", "Support Genix - Helpdesk", "1.4.59", "1.4.60"),
}
FOLDER, TITLE, LAST, NEXT = PLUGINS[os.environ.get("WPP_PRODUCT", "quizmaker")]
VERSION = LAST if os.environ.get("WPP_MODE", "patched") == "vuln" else NEXT
VARIANT = os.environ.get("WPP_VARIANT", "")
if VARIANT == "free":
    VERSION = "6.7.2.10"
if VARIANT == "agency":
    VERSION = "31.8.6"
PREFIX = os.environ.get("WPP_PREFIX", "")
BASE = "%s/wp-content/plugins/%s/" % (PREFIX, FOLDER)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == BASE + ("README.txt" if FOLDER == "quiz-maker" else "readme.txt") and VARIANT in ("", "free", "agency"):
            self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION))
        elif path == PREFIX + "/":
            if VARIANT == "libs":
                assets = ["assets/swiper/swiper.min.js?ver=1.2.3", "assets/js/select2.min.js?ver=1.4.0",
                          "public/css/style.css?ver=7.0.1", "vendor/x/x.js?ver=8.1.0"]
            else:
                assets = ["assets/js/select2.min.js?ver=1.0.13", "public/js/public.js?ver=" + VERSION + "-1700000000"]
            html = "".join('<script src="%s%s"></script>\n' % (BASE, a) for a in assets)
            self._send(200, "<html><body>" + html + "</body></html>", "text/html")
        else:
            self._send(404, "Not Found")

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
