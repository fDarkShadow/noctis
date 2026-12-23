#!/usr/bin/env python3
"""Musicco getAlbum directory download.

MUSICCO_MODE is vuln / vuln_windows / patched (parent kept inside the music folder) / blanket (the same archive for any directory) /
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
PREFIX = os.environ.get("MUSICCO_PREFIX", "")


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
        if PREFIX:
            if not self.path.startswith(PREFIX + "/"):
                return self._send(404, "Not Found")
            self.path = self.path[len(PREFIX):]
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        cookie = [] if MODE == "other" else [("Set-Cookie", "musicco=noctismock; path=/")]
        if url.path != "/":
            return self._send(404, "Not Found")
        if "getAlbum" not in query:
            return self._send(200, "<title>Musicco</title>", headers=cookie)
        parent = query.get("parent", [""])[0]
        album = re.sub(r"[^A-Za-z0-9]", "", query.get("album", [""])[0])
        windows = MODE == "vuln_windows"
        target = "/Windows/System32/drivers/etc" if windows else "/etc/default"
        found = parent.endswith(target) and ".." in parent
        if MODE == "blanket" or (MODE in ("vuln", "vuln_windows", "other") and found):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                for entry in ("hosts", "services") if windows else ("useradd",):
                    archive.writestr(entry, "noctis mock\n")
            headers = cookie + [("Content-Disposition", f'attachment;filename="{album}.zip"')]
            return self._send(200, buf.getvalue(), "application/zip", headers)
        return self._send(200, "", headers=cookie)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
