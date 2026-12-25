#!/usr/bin/env python3
"""WordPress WP Mobile Detector resize.php mock (CVE-2016-15043).

GET <dir>/wp-content/plugins/wp-mobile-detector/resize.php?src=data://text/plain;base64,<b64>
    -> stores the decoded text in the cache folder and answers a GIF
GET <dir>/wp-content/plugins/wp-mobile-detector/cache/plain;base64,<b64>  -> the stored text
GET <dir>/wp-content/plugins/wp-mobile-detector/readme.txt  -> Stable tag 3.5 (3.6 when patched)
GET <dir>/wp-content/plugins/wp-mobile-detector/resize.php without src  -> the placeholder GIF

WPMD_MODE
  vuln     the data:// URL is fetched and stored under the cache folder
  patched  resize.php answers its GIF but stores no non-image file (3.6 behaviour)
  nowrite  resize.php answers a GIF but stores nothing (FP guard)
  noresize readme announces 3.5 but resize.php is absent (FP guard)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPMD_MODE", "patched")
BASE = "/wp-content/plugins/wp-mobile-detector/"
GIF = "GIF89a\x01\x00\x01\x00\x80\x00\x00"
CACHE = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        for b in ("/wordpress", "/blog"):
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path == BASE + "readme.txt":
            version = "3.6" if MODE == "patched" else "3.5"
            return self._send(200, "=== WP Mobile Detector ===\nStable tag: %s\n" % version)
        if path == BASE + "resize.php" and MODE != "noresize":
            if not u.query:
                return self._send(200, GIF, "image/gif")
            if MODE == "patched":
                return self._send(200, GIF, "image/gif")
            src = (parse_qs(u.query).get("src") or [""])[0]
            pre = "data://text/plain;base64,"
            if not src.startswith(pre):
                return self._send(404, "Not found")
            if MODE == "vuln":
                try:
                    CACHE["plain;base64," + src[len(pre):]] = base64.b64decode(src[len(pre):]).decode("latin-1")
                except Exception:
                    return self._send(500, "bad")
            return self._send(200, GIF, "image/gif")
        if path.startswith(BASE + "cache/"):
            name = unquote(path[len(BASE + "cache/"):])
            if name in CACHE:
                return self._send(200, CACHE[name])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
