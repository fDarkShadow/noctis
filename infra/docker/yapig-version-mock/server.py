#!/usr/bin/env python3
"""YaPiG gallery mock (no CVE) — version footer on the gallery root.

GET <dir>/   (dir: "", /yapig, /gallery, /photos, /photo)

YAPG_MODE
  vuln     footer "Powered by YaPig V0.93" (affected release)
  patched  footer of a fixed release (V0.95b)
  other    affected-looking version number but a different product footer (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("YAPG_MODE", "patched")
PAGE = '<html><body><h1>Gallery</h1><p>Powered by <a href="http://x.invalid">YaPig</a> V0.93</p></body></html>'
FIXED = PAGE.replace("V0.93", "V0.95b")
OTHER = PAGE.replace("YaPig", "SomeGallery")
BASES = ("/yapig", "/gallery", "/photos", "/photo")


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
        path = urlsplit(self.path).path
        if path not in ("/",) + tuple(b + "/" for b in BASES):
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, PAGE)
        if MODE == "other":
            return self._send(200, OTHER)
        self._send(200, FIXED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
