#!/usr/bin/env python3
"""Instant Appointment (CVE-2026-15282): unauthenticated gallery upload from a data: URL.
IA_UPLOAD=inert stores the file but never executes PHP."""
import os
import re
import time
from base64 import b64decode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("IA_MODE", "patched") == "vuln"
INERT = os.environ.get("IA_UPLOAD", "exec") == "inert"
VERSION = "1.2" if VULN else "1.3"
README = f"## Instant Appointment\n\n* Stable tag: {VERSION}\n"
LAYOUT = os.environ.get("IA_LAYOUT", "month")
UPLOADS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/instant-appointment/readme.md":
            self._send(200, README)
            return
        url = urlsplit(self.path)
        search = parse_qs(url.query).get("search", [""])[0]
        if search and parse_qs(url.query).get("rest_route") == ["/wp/v2/media"]:
            hits = [f'{{"source_url":"http:\\/\\/localhost{p}"}}'.replace("/wp-content/uploads/", "\\/wp-content\\/uploads\\/")
                    for p in UPLOADS if search in p]
            self._send(200, "[" + ",".join(hits) + "]", "application/json")
            return
        code = UPLOADS.get(self.path)
        if code is None:
            self._send(404, "Not found")
        elif INERT:
            self._send(200, code)
        else:
            m = re.search(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", code)
            UPLOADS.pop(self.path, None)
            self._send(200, f"NOCTIS{int(m.group(1)) * int(m.group(2))}END" if m else "", "text/html")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        name = form.get("user_galerie[0][0]", [""])[0]
        source = form.get("user_galerie[0][1]", [""])[0]
        if (VULN and self.path == "/wp-admin/admin-ajax.php" and form.get("action") == ["add_gallery_to_vendor"]
                and re.fullmatch(r"noctis_[a-z0-9]+\.php", name) and source.startswith("data://")):
            folder = "2000/01" if LAYOUT == "other-month" else time.strftime("%Y/%m", time.gmtime())
            UPLOADS[f"/wp-content/uploads/{folder}/{name}"] = b64decode(source.split(",", 1)[1]).decode("latin-1")
            self._send(200, '{"code":400,"message":"error"}', "application/json")
        else:
            self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
