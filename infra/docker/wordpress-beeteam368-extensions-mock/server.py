#!/usr/bin/env python3
"""BeeTeam368 Extensions version mock (CVE-2025-25174). The asset URL is a guess: the paid package is not public.

BT_MODE: vuln (readme 1.9.4), patched (readme 1.9.5), asset (no readme, the home page links a plugin asset of 1.9.4),
  libs (no readme, only bundled libraries and core assets),
  newer (no readme, a plugin asset of 2.3.0 next to a library of 1.0.0), other (another plugin's readme).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BT_MODE", "patched")
BASE = "/wp-content/plugins/beeteam368-extensions/"


def link(path, ver):
    return '<link rel="stylesheet" href="%s%s?ver=%s">' % (BASE, path, ver)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == BASE + "readme.txt" and MODE in ("vuln", "patched", "other"):
            title = "Another Plugin" if MODE == "other" else "BeeTeam368 Extensions"
            version = "1.9.5" if MODE == "patched" else "1.9.4"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        if path == "/" and MODE == "asset":
            return self._send(200, link("assets/front-end/swiper/swiper-bundle.min.css", "1.4.0")
                              + link("assets/front-end/main.css", "1.9.4"))
        if path == "/" and MODE == "newer":
            return self._send(200, link("assets/front-end/main.css", "2.3.0")
                              + link("assets/front-end/notify/notify.min.js", "1.0.0"))
        if path == "/" and MODE == "libs":
            return self._send(200, link("assets/front-end/swiper/swiper-bundle.min.css", "1.4.0")
                              + link("assets/front-end/select2/select2.min.css", "1.0.8")
                              + link("assets/front-end/main.css", "6.7.1"))
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
