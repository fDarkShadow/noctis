#!/usr/bin/env python3
"""WordPress site with the Print My Blog plugin (CVE-2024-33907).

LOT_MODE    vuln     /?pmb_loading=1 fails inside the loading page (500, WordPress critical error)
            patched  /?pmb_loading=1 is refused by the nonce check (403)
            silent   /?pmb_loading=1 answers the home page (loading page not observable)
            broken   every page of the site fails with the critical error
LOT_README  body of the plugin readme.txt
LOT_PREFIX  optional directory the site lives under (e.g. /wordpress)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
README = os.environ.get("LOT_README", "")
PREFIX = os.environ.get("LOT_PREFIX", "")
CRITICAL = "<div class=\"wp-die-message\"><p>There has been a critical error on this website.</p></div>"
EXPIRED = "<div class=\"wp-die-message\"><p>The link you followed has expired.</p></div>"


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
        url = urlsplit(self.path)
        if url.path == PREFIX + "/wp-content/plugins/print-my-blog/readme.txt":
            return self._send(200, README, "text/plain")
        if url.path != PREFIX + "/":
            return self._send(404, "Not found")
        if MODE == "broken":
            return self._send(500, CRITICAL)
        if "pmb_loading" in parse_qs(url.query):
            if MODE == "vuln":
                return self._send(500, CRITICAL)
            if MODE == "patched":
                return self._send(403, EXPIRED)
        return self._send(200, "<title>Blog</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
