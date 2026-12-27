#!/usr/bin/env python3
"""SVT Simple lightbox mock. SVT_MODE: vuln (raw echo), patched (HTML-escaped), echo (catch-all that
repeats the query string on any path, without the lightbox page)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SVT_MODE", "patched")
PATH = os.environ.get("SVT_PREFIX", "") + "/wp-content/plugins/svt-simple/public/partials/svt-simple-lightbox.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html>" + unquote(url.query) + "</html>")
            return
        if url.path != PATH:
            self._send(404, "Not found")
            return
        args = parse_qs(url.query)
        zoom = args.get("theZoom", [""])[0]
        if MODE != "vuln":
            zoom = html.escape(zoom)
        self._send(200, '<!DOCTYPE html>\n<html><head><title>SVT Simple</title></head><body>\n'
                   '<div id="svt_simple_pano"></div>\n<script type="text/javascript">\n'
                   'var panoramaOptions = {\n\t\t\t\tzoom: ' + zoom + ',\n};\n'
                   'var p = new google.maps.StreetViewPanorama(null, panoramaOptions);\n</script></body></html>\n')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
