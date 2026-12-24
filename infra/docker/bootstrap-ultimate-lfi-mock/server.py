#!/usr/bin/env python3
"""Bootstrap Ultimate theme mock (CVE-2024-13545).

BU_MODE: vuln (1.4.9, docs page includes the file), subdir (same under /blog), nodocs (1.4.9, docs
directory removed: version only), echo (docs page prints OPML for any file name, so the control
must refuse the proof), patched (a later release, no inclusion), other (another theme), catchall
(answers every path with an OPML document).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BU_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
THEME = PREFIX + "/wp-content/themes/bootstrap-ultimate"
VERSION = "1.5.0" if MODE == "patched" else "1.4.9"
NAME = "Other Theme" if MODE == "other" else "Bootstrap Ultimate"
OPML = '<?xml version="1.0"?>\n<opml version="1.0"><head><title>Links</title></head><body></body></opml>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "<html><body>" + OPML + "</body></html>")
        if url.path == THEME + "/style.css":
            return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (NAME, VERSION), "text/css")
        if url.path == THEME + "/docs/index.php" and MODE not in ("nodocs", "other"):
            page = parse_qs(url.query).get("page", [""])[0]
            body = "<html><head><title>Docs</title></head><body>"
            if MODE == "echo" or (MODE != "patched" and page == "../../../../wp-links-opml"):
                body += OPML
            elif MODE != "patched" and page:
                body += "<b>Warning</b>: include_once(): Failed opening '%s.php' for inclusion" % "page"
            return self._send(200, body + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
