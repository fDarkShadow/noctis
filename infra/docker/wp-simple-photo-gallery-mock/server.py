#!/usr/bin/env python3
"""WordPress Simple Photo Gallery mock — wppg_photo_details gallery_id blind SQL injection.

Serves /index.php/wppg_photogallery/wppg_photo_details/?gallery_id=<n>
(also under /wordpress and /blog). In vuln mode gallery_id is spliced into the SQL as
a number, so `1 AND (SELECT * FROM (SELECT(SLEEP(d)))x)` sleeps d seconds.

WPSPG_MODE:
  vuln     injectable
  patched  gallery_id is cast to an integer: no delay
  tarpit   not injectable, but every request containing SLEEP is held 9 s
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WPSPG_MODE", "patched")
SLEEP_RE = re.compile(r"^\d+\s+AND\s+\(\s*SELECT\s+\*\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\((\d+)\)\s*\)\s*\)\s*\w+\s*\)$", re.I)
SCRIPT = "/index.php/wppg_photogallery/wppg_photo_details/"
BASES = ("/wordpress", "/blog")
PAGE = (
    "<html><head><link rel='stylesheet' href='/wp-content/plugins/simple-photo-gallery/css/style.css'></head>"
    "<body><h1>Photo</h1></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        for b in BASES:
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path == SCRIPT:
            gid = parse_qs(url.query, keep_blank_values=True).get("gallery_id", [""])[0]
            if MODE == "tarpit" and "sleep" in url.query.lower():
                time.sleep(9)
            elif MODE == "vuln":
                m = SLEEP_RE.match(gid)
                if m:
                    time.sleep(int(m.group(1)))
            return self._send(200, PAGE)
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
