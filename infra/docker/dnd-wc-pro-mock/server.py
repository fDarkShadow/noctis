#!/usr/bin/env python3
"""Mock of Drag and Drop Multiple File Upload (Pro) for WooCommerce (CVE-2025-5746, CVE-2025-49885).

DNDPRO_MODE  "vuln" readme 1.7.1, "patched" readme 1.7.2, "bundle" readme 5.0.5, "bundlefixed" readme 5.0.7,
             "v506" readme 5.0.6,
             "assets" no readme but plugin assets at 5.0.3, "libs" no readme, only bundled libraries at old versions,
             "mixed" no readme and plugin assets that disagree (1.1.0 and 1.7.3), "other" no such plugin
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DNDPRO_MODE", "patched")
BASE = "/wp-content/plugins/drag-and-drop-file-uploads-wc-pro/"
README = {"vuln": "1.7.1", "patched": "1.7.2", "bundle": "5.0.5", "bundlefixed": "5.0.7", "v506": "5.0.6"}


def asset(path, ver):
    return "<script src='%s%s?ver=%s' id='x-js'></script>\n" % (BASE, path, ver)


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
        if self.path == BASE + "readme.txt" and MODE in README:
            self._send(200, "=== Drag and Drop Multiple File Upload (Pro) - WooCommerce ===\nStable tag: %s\n" % README[MODE],
                       "text/plain")
            return
        if self.path != "/":
            self._send(404, "Not found")
            return
        page = "<html><head><meta name=\"generator\" content=\"WordPress 6.8.1\" />\n"
        if MODE == "assets":
            page += asset("assets/js/swiper.min.js", "1.4.0") + asset("assets/js/wc-drag-n-drop.js", "5.0.3")
        elif MODE == "mixed":
            page += asset("assets/js/uploader.min.js", "1.1.0") + asset("assets/js/wc-drag-n-drop.js", "1.7.3")
        elif MODE == "libs":
            page += asset("assets/js/swiper.min.js", "1.4.0") + asset("assets/vendor/select2.js", "1.0.3")
            page += asset("assets/js/frontend.js", "6.8.1")
        self._send(200, page + "</head><body>shop</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
