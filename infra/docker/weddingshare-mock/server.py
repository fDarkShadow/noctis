#!/usr/bin/env python3
"""WeddingShare home page and media viewer popup (CVE-2026-134679), markup copied from 1.8.2."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln: 1.8.2 with one item (id 3) | empty: 1.8.2 without uploads | patched: 1.9.0, popups stay empty
# older: 1.7.2, before the media viewer existed
# other: another application that serves a path on every popup
MODE = os.environ.get("WEDDINGSHARE_MODE", "patched")


def popup(collection, src):
    image = ' src="%s"' % src if src else ""
    return ('<div id="media-viewer-popup">\n<div class="media-viewer" data-media-viewer-index="1" '
            'data-media-viewer-collection="%s">\n<img class="media-viewer-image"%s />\n</div>\n</div>\n' % (collection, image))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            if self.path == "/":
                return self._send(200, "<html><title>Gallery</title></html>")
            return self._send(200, popup("party", "/uploads/x/y.jpg"))
        if self.path == "/":
            version = {"patched": "1.9.0", "older": "1.7.2"}.get(MODE, "1.8.2")
            return self._send(200, '<html><title>WeddingShare</title><a href="https://github.com/Cirx08/WeddingShare">'
                                   '<i></i> WeddingShare v%s &copy; Cirx08 2026</a></html>' % version)
        if self.path.startswith("/MediaViewer/GalleryItem/"):
            if MODE == "vuln" and self.path.endswith("/3"):
                return self._send(200, popup("party", "/uploads/8f2a1c/a1b2c3.jpg"))
            return self._send(200, popup("", ""))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
