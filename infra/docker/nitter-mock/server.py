#!/usr/bin/env python3
"""Nitter /video mock. NITTER_MODE: vuln | patched | customkey (vulnerable route, own hmacKey) | other."""
import hashlib
import hmac
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlparse

from mocklib import serve

MODE = os.environ.get("NITTER_MODE", "patched")
KEY = b"q9v2-random-key" if MODE == "customkey" else b"secretkey"
PAGE = ('<!DOCTYPE html><html><head><title>Error | nitter</title>'
        '<meta property="og:site_name" content="Nitter"></head><body><div class="error-panel">'
        '<span>%s</span></div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, message):
        body = (PAGE % message).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.split("/")
        if MODE == "other":
            return self._send(404, "Page not found")
        if len(parts) != 4 or parts[1] != "video":
            return self._send(404, "Page not found")
        url = unquote(parts[3])
        u = urlparse(url)
        allowed = u.scheme in ("http", "https") and (u.hostname or "") in ("video.twimg.com", "twitter.com")
        if (MODE == "patched" and not allowed) or "http" not in url:
            return self._send(404, "Page not found")
        good = hmac.new(KEY, url.encode(), hashlib.sha256).hexdigest()[:13].upper()
        if parts[2] != good:
            return self._send(403, "Failed to verify signature")
        if u.port != 1 and ".mp4" in url:
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except OSError:
                pass
        self._send(404, "Page not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
