#!/usr/bin/env python3
# Mock of WordPress WP Directory Kit field_search (CVE-2026-18473).
# WDK_MODE: vuln (1.5.4) | patched (1.5.5) | no_location (1.5.4, empty directory) |
#   redirect_all (patched site that redirects every field_search) | other (no plugin)
# WDK_DIR: WordPress URL prefix.
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _404(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

MODE = os.environ.get("WDK_MODE", "patched")
DIR = os.environ.get("WDK_DIR", "")
VERSION = "1.5.5" if MODE in ("patched", "redirect_all") else "1.5.4"
README = "=== WP Directory Kit ===\nContributors: listingthemes\nStable tag: %s\n" % VERSION


class Handler(Base):
    def _search(self):
        url = urlsplit(self.path)
        term = parse_qs(url.query).get("field_search", [""])[0]
        if MODE == "other" or url.path != DIR + "/" or not term:
            return False
        inj = re.fullmatch(r"' OR (\d+)=(\d+) -- -", term)
        hit = MODE == "vuln" and inj and inj.group(1) == inj.group(2)
        if MODE == "redirect_all" or hit:
            self._send(302, "", headers={"Location": "http://%s%s/?search_location=1" % (self.headers.get("Host"), DIR)})
        else:
            self._send(200, "<html><body>Home</body></html>")
        return True

    def do_GET(self):
        if self._search():
            return
        if MODE != "other" and self.path == DIR + "/wp-content/plugins/wpdirectorykit/README.txt":
            return self._send(200, README, "text/plain")
        self._404()

    def do_POST(self):
        self._body()
        if not self._search():
            self._404()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
