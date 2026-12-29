#!/usr/bin/env python3
"""My Reservation System preview.php. MRS_MODE: vuln | patched | other."""
import base64
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MRS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            # Catch-all that echoes its query string: the marker is only there in base64.
            return self._send(200, '<meta HTTP-EQUIV="CONTENT-TYPE" content="text/html">%s' % unquote(url.query))
        if url.path == "/wp-content/plugins/my-reservation-system/preview.php":
            value = parse_qs(url.query).get("val", [""])[0]
            out = unquote(base64.b64decode(value).decode("utf-8", "replace"))
            if MODE == "patched":
                out = html.escape(out)
            return self._send(200, '<!DOCTYPE html><html lang="en-US"><head><title></title>'
                              '<meta HTTP-EQUIV="CONTENT-TYPE" CONTENT="text/html; charset=utf-8"></head><body>\n%s\n</body></html>' % out)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
