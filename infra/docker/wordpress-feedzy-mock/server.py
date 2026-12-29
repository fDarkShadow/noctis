#!/usr/bin/env python3
"""WordPress + RSS Aggregator by Feedzy mock (CVE-2025-11467).

FEEDZY_MODE=vuln:    Feedzy 5.1.1; POST /wp-json/feedzy/v1/lazy/ with the page nonce fetches args[feeds].
FEEDZY_MODE=patched: Feedzy 5.1.2; the same call is refused (the nonce is not bound to that feed address).
FEEDZY_NO_README=1:  the readme is not served. FEEDZY_NO_LAZY=1: no page shows a lazy feed.
FEEDZY_TITLE:        overrides the readme title.
"""
import json
import os
import ssl
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("FEEDZY_MODE", "patched") == "vuln"
TITLE = os.environ.get("FEEDZY_TITLE", "RSS Aggregator by Feedzy")
NONCE = "5f42810c00"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(200, '<html><body><a href="/latest-news/">News</a></body></html>')
        elif path == "/latest-news/" and not os.environ.get("FEEDZY_NO_LAZY"):
            host = self.headers.get("Host", "localhost")
            url = ("http://%s/wp-json/feedzy/v1/lazy/" % host).replace("/", "\\/")
            self._send(200, "<html><body><div class='feedzy-lazy'>Loading...</div><script>"
                       'var feedzy = {"url":"%s","rest_nonce":"020ae0363b","nonce":"%s"};'
                       "</script></body></html>" % (url, NONCE))
        elif path == "/wp-content/plugins/feedzy-rss-feeds/readme.txt" and not os.environ.get("FEEDZY_NO_README"):
            self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, "5.1.1" if VULN else "5.1.2"), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin1"))
        if self.path != "/wp-json/feedzy/v1/lazy/":
            self._send(404, "Not found")
        elif data.get("nonce", [""])[0] != NONCE:
            self._send(400, '{"code":"rest_invalid_param"}', "application/json")
        elif not VULN:
            self._send(200, '{"success":false,"data":{"message":"Security check failed."}}', "application/json")
        else:
            url = data.get("args[feeds]", [""])[0]
            if url.startswith(("http://", "https://")):
                try:
                    urllib.request.urlopen(url, timeout=5, context=ssl._create_unverified_context()).read(1024)
                except OSError:
                    pass
            self._send(200, json.dumps({"success": True, "data": {"content": "Feed has no items."}}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
