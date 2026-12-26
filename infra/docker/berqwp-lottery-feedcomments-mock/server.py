#!/usr/bin/env python3
"""WordPress mock for CVE-2024-37228, -43160, -43918, -49216 and -49242.

WP4123_MODE:
  vuln      every plugin at an affected release
  patched   releases outside the ranges; upload routes refuse the file
  gated     affected releases, upload handlers closed (licence key set, no bank transfer, no PHP write)
  other     not WordPress: every path answers 200 with the same page
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WP4123_MODE", "patched")
OLD = MODE in ("vuln", "gated")
READMES = {
    "instawp-connect": ("=== InstaWP Connect - 1-click WP Staging & Migration ===", "0.1.0.38" if OLD else "0.1.0.39"),
    "searchpro": ("=== BerqWP - Core Web Vitals & PageSpeed Optimization Using Cloud ===", "1.7.6" if OLD else "1.7.7"),
    "woo-producttables-pro": ("=== Product Table for WooCommerce PRO ===", "1.9.4" if OLD else "1.9.5"),
    "feed-comments-number": ("=== Plugin Name ===\nContributors: jclay06", "0.2.1" if OLD else "0.2.2"),
    "digital-lottery": ("=== Digital Lottery ===", "3.0.5" if OLD else "3.0.6"),
}
FILES = {}
PAYLOAD = re.compile(r"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\); \?>")
FCN = "/wp-content/plugins/feed-comments-number/fonts/"


def store(path, data):
    """Keep the product an uploaded probe would print."""
    m = PAYLOAD.search(data)
    if m and re.fullmatch(r"/(?:wp-content/plugins/feed-comments-number/fonts/)?noctis-[0-9a-f]+\.php", path):
        FILES[path] = "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2)))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _catch_all(self):
        if MODE != "other":
            return False
        self._send(200, "<html><body>welcome</body></html>")
        return True

    def do_GET(self):
        if self._catch_all():
            return
        path = urlsplit(self.path).path
        m = re.fullmatch(r"/wp-content/plugins/([a-z-]+)/readme\.txt", path)
        if m and m.group(1) in READMES:
            title, version = READMES[m.group(1)]
            return self._send(200, f"{title}\nStable tag: {version}\n", "text/plain")
        if path in FILES:
            return self._send(200, FILES.pop(path))  # the probe deletes itself
        if path == "/":
            return self._send(200, "<html><head></head><body>blog</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        if self._catch_all():
            return
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-admin/admin-ajax.php":
            if query.get("action") == ["save_checkout_image_upload"] and MODE == "vuln":
                return self._send(200, "")
            return self._send(400, "0")
        if query.get("rest_route") == ["/optifer/v1/store-webp"]:
            form = parse_qs(raw)
            if MODE == "vuln" and form.get("license_key_hash") == ["d41d8cd98f00b204e9800998ecf8427e"]:
                name = form.get("url", [""])[0]
                store("/" + name, base64.b64decode(form.get("image", [""])[0]).decode("utf-8", "replace"))
                return self._send(200, "", "application/json")
            return self._send(403 if MODE == "patched" else 200, "", "application/json")
        if url.path == "/":
            m = re.search(r'name="font"; filename="([^"]+)"', raw)
            if m and MODE == "vuln":
                store(FCN + m.group(1), raw)
            return self._send(200, "<html><head></head><body>blog</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
