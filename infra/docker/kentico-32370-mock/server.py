#!/usr/bin/env python3
"""Kentico Xperience 13 ContentUploader + GetResource mock (CVE-2025-32370).

MultiFileUploader.ashx stores an anonymous upload of an accepted type (no svg) under the temporary
folder when Complete=false; GetResource.ashx?image= reads a path, and unpacks "[name.zip]/entry".

KENTICO_MODE:
  vuln      hotfix < 178
  patched   hotfix 178+: the upload is accepted but the handler no longer reads inside archives
  catchall  not Kentico: every GET answers the unpacked SVG, whatever the path
KENTICO_BASE: virtual directory of the application (e.g. /Kentico13_Admin).
"""
import io
import os
import re
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KENTICO_MODE", "patched")
BASE = os.environ.get("KENTICO_BASE", "")
ALLOWED = ("zip", "txt", "pdf", "png", "jpg", "xml")
TEMP = "~/App_Data/CMSTemp/MultiFileUploader/00/00000000-0000-0000-0000-000000000000/"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        url = urllib.parse.urlsplit(self.path)
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        q = urllib.parse.parse_qs(url.query)
        name = q.get("Filename", [""])[0]
        if url.path != BASE + "/CMSModules/Content/CMSPages/MultiFileUploader.ashx":
            return self._send(404, b"Not found")
        if not re.fullmatch(r"[\w-]+\.(%s)" % "|".join(ALLOWED), name) or len(FILES) > 100:
            return self._send(200, b"The file type is not allowed.")
        FILES[name] = data
        self._send(200)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, b'<svg xmlns="http://www.w3.org/2000/svg"><title>noctis-zip-entry-read</title></svg>', "image/svg+xml")
        if url.path != BASE + "/CMSPages/GetResource.ashx":
            return self._send(404, b"Not found")
        image = urllib.parse.parse_qs(url.query).get("image", [""])[0]
        m = re.fullmatch(re.escape(TEMP) + r"\[([\w-]+\.zip)\]/([\w.-]+)", image)
        if MODE != "vuln" or not m or m.group(1) not in FILES:
            return self._send(404, b"Not found")
        try:
            body = zipfile.ZipFile(io.BytesIO(FILES[m.group(1)])).read(m.group(2))
        except (KeyError, zipfile.BadZipFile):
            return self._send(404, b"Not found")
        self._send(200, body, "image/svg+xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
