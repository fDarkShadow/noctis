#!/usr/bin/env python3
"""WordPress with Case Theme User. CTU_MODE: vuln (1.0.3) | asset (version on assets only) | noversion | mixed (1.0.4 with a 1.0.0 library) | libs (only bundled libraries) | patched (1.0.4) | other"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("CTU_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def _reply(self):
        body = self._body()
        path = self.path.split("?", 1)[0]
        if path == "/wp-admin/admin-ajax.php":
            if MODE != "other" and body == "action=facebook_ajax_login":
                return self._send(403, "-1")
            return self._send(400, "0")
        version = "1.0.4" if MODE == "patched" else "1.0.3"
        if path == "/wp-content/plugins/case-theme-user/readme.txt" and MODE in ("vuln", "patched"):
            return self._send(200, "=== Case Theme User ===\nStable tag: %s\n" % version, "text/plain")
        if path == "/":
            ver = {"asset": "1.0.3", "noversion": "6.8.2"}.get(MODE, version)
            asset = "" if MODE == "other" else '<script src="/wp-content/plugins/case-theme-user/assets/js/main.js?ver=%s"></script>' % ver
            if MODE == "mixed":
                asset = '<script src="/wp-content/plugins/case-theme-user/assets/libs/popup.min.js?ver=1.0.0"></script>' + asset.replace("ver=1.0.3", "ver=1.0.4")
            if MODE == "libs":
                asset = '<script src="/wp-content/plugins/case-theme-user/assets/libs/popup.min.js?ver=1.0.0"></script><script src="/wp-content/plugins/case-theme-user/assets/js/swiper.min.js?ver=1.0.1"></script>'
            return self._send(200, "<html><head><title>Shop</title>%s</head></html>" % asset)
        self._send(404, "Not found")

    def do_GET(self):
        self._reply()

    def do_POST(self):
        self._reply()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
