#!/usr/bin/env python3
import base64, json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("WPREM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        version = "2.8" if VULN else "3.0"
        plugin = "/wp-content/plugins/wp-realestate-manager/"
        if VARIANT == "other":
            return self._send(200, "<html><title>Some site</title></html>", "text/html")
        if path == plugin + "readme.txt" and VARIANT == "":
            return self._send(200, "=== WP Real Estate Manager ===\nStable tag: %s\n" % version)
        if path == "/":
            if VARIANT == "mixed":
                tags = [plugin + "assets/css/iconmoon.css?ver=1.0.0", plugin + "assets/js/wp-rem-front.js?ver=3.1",
                        plugin + "assets/js/responsive-calendar.js?ver=2.2"]
            elif VARIANT == "libs":
                tags = [plugin + "assets/js/swiper.min.js?ver=2.5.1", plugin + "assets/vendor/x.js?ver=1.0.0",
                        plugin + "assets/js/main.js?ver=6.7.1", plugin + "assets/js/map-clusterer.js?ver=1.0.1"]
            else:
                tags = [plugin + "assets/js/select2.min.js?ver=1.0.0",
                        plugin + "assets/js/wp-rem-front.js?ver=" + version]
            return self._send(200, "<html><head>%s</head></html>"
                              % "".join('<script src="%s"></script>' % t for t in tags), "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
