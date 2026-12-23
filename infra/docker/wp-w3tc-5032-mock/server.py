#!/usr/bin/env python3
# Mock for CVE-2026-5032, modelled on WordPress with W3 Total Cache 2.9.3 and 2.9.4.
# W3TC_MODE: vuln (footer lost with the W3TC User-Agent), leak (same, page with a fragment tag),
#   nofooter / patched_nofooter (no footer comment, readme 2.9.3 / 2.9.4), patched, other (no plugin, random page),
#   challenge (2.9.4 behind a filter that answers that User-Agent with another page).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("W3TC_MODE", "patched")
VERSION = "2.9.4" if MODE.startswith("patched") or MODE == "challenge" else "2.9.3"
FOOTER = "<!--\nPerformance optimized by W3 Total Cache. Learn more: https://www.boldgrid.com/w3-total-cache/\n\nServed from: mock @ 2026-01-01 00:00:00 by W3 Total Cache\n-->\n"
FRAGMENT = "<!-- mfunc mocktoken -->echo 1;<!-- /mfunc mocktoken -->"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        bypass = VERSION == "2.9.3" and "w3 total cache" in self.headers.get("User-Agent", "").lower()
        if path == "/wp-content/plugins/w3-total-cache/readme.txt" and MODE != "other":
            return self._send(200, "=== W3 Total Cache ===\nStable tag: %s\n" % VERSION)
        if path != "/":
            return self._send(404, "Not found")
        ua = self.headers.get("User-Agent", "")
        if MODE == "challenge" and ua == "W3 Total Cache":
            return self._send(200, "<html><head><title>Checking your browser</title></head></html>\n")
        fragment = ""
        if MODE == "leak":
            # the plugin replaces the tag by its output unless processing is skipped
            fragment = FRAGMENT if bypass else "1"
        footer = "" if bypass or MODE.endswith("nofooter") or MODE == "other" else FOOTER
        self._send(200, "<html><head><title>Mock</title></head><body>%s</body></html>\n%s" % (fragment, footer))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
