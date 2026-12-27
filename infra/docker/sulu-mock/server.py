#!/usr/bin/env python3
"""Sulu media download URL (CVE-2024-47617). Only media 3 exists.

SULU_MODE  vuln     2.6.4: the requested file name is printed in the 404 reply
           patched  2.6.5: the reply names only the media
           old      2.6.3: the name is ignored and the file is served
           other    a site that is not Sulu
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SULU_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):

        parts = self.path.split("?")[0].split("/")
        if MODE == "other" or len(parts) != 5 or parts[1] != "media" or parts[3] != "download":
            return self._send(404, "<html><body>Not found</body></html>")
        media, name = parts[2], unquote(parts[4])
        if media != "3":
            body = "" if MODE == "old" else 'Invalid version "" for media with ID "%s".' % media
            return self._send(404, body)
        if MODE == "old":
            return self._send(206, "%", "application/pdf")
        shown = ' "%s"' % name if MODE == "vuln" else ""
        self._send(404, 'Invalid file name%s for media with ID "%s".' % (shown, media))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
