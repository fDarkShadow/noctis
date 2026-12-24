#!/usr/bin/env python3
"""WordPress File Away mock (CVE-2025-2539). FA_MODE: vuln, patched (hypothetical 3.9.9.1 that refuses anonymous link
requests), nononce (vulnerable, front page without the plugin token), catchall (every download returns a GIF), other.
FA_DIR: WordPress directory. No file of the container is read."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FA_MODE", "patched")
DIR = os.environ.get("FA_DIR", "")
NONCE = "dc0ae1ee1b"
GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff;"
LINKS = {"=YW6n5": True, "==gZp9": False}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body><h1>Welcome</h1></body></html>")
        if url.path == DIR + "/wp-content/plugins/file-away/readme.txt" and MODE != "catchall":
            version = "3.9.9.1" if MODE == "patched" else "3.9.9.0.1"
            return self._send(200, "\ufeff=== File Away ===\nContributors: thomstark\nStable tag: %s\n" % version,
                              "text/plain; charset=utf-8")
        if url.path != DIR + "/":
            return self._send(404, "Not found")
        query = parse_qs(url.query)
        if "fileaway_download" in query:
            exists = LINKS.get(query.get("fileaway", [""])[0])
            if exists or MODE == "catchall":
                return self._send(200, GIF, "image/gif", [("Content-Disposition", 'attachment; filename="blank.gif"')])
            return self._send(200, "Sorry. That file could not be found.")
        token = ""
        if MODE != "nononce":
            ajax = "http:\\/\\/wp.local\\/wp-admin\\/admin-ajax.php"
            token = '<script>var fileaway_stats = {"ajaxurl":"%s","nonce":"%s"};</script>' % (ajax, NONCE)
        self._send(200, "<html><head>%s</head><body>Blog</body></html>" % token)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        data = parse_qs(body)
        if MODE == "other" or urlsplit(self.path).path != DIR + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if data.get("action") != ["fileaway-stats"] or data.get("nonce") != [NONCE] or MODE == "patched":
            return self._send(200, "Go directly to jail.")
        key = "=YW6n5" if data.get("file", [""])[0] == "wp-includes/images/blank.gif" else "==gZp9"
        link = "http:\\/\\/wp.local?fileaway_download=1&fileaway=%s&nonce=95f3263f00" % key
        self._send(200, '"%s"' % link, "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
