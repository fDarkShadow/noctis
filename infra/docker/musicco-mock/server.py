#!/usr/bin/env python3
"""Musicco getAlbum directory download.

MUSICCO_MODE is vuln / patched (parent kept inside the music folder) / blanket (the same archive for any directory) /
other (no Musicco session cookie).
"""
import os
import re
import io
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MUSICCO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        cookie = [] if MODE == "other" else [("Set-Cookie", "musicco=noctismock; path=/")]
        if url.path != "/":
            return self._send(404, "Not Found")
        if "getAlbum" not in query:
            return self._send(200, "<title>Musicco</title>", headers=cookie)
        parent = query.get("parent", [""])[0]
        album = re.sub(r"[^A-Za-z0-9]", "", query.get("album", [""])[0])
        found = parent.endswith("/etc/default") and ".." in parent
        if MODE == "blanket" or (MODE in ("vuln", "other") and found):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("useradd", "SHELL=/bin/sh\n")
            headers = cookie + [("Content-Disposition", f'attachment;filename="{album}.zip"')]
            return self._send(200, buf.getvalue(), "application/zip", headers)
        return self._send(200, "", headers=cookie)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
