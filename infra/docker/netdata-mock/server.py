#!/usr/bin/env python3
"""Netdata mock: ilove.svg as answered by v2.2.6 (vuln) and v2.3.1 (patched, endpoint removed)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("NETDATA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Netdata Embedded HTTP Server v2.2.6"

    def log_message(self, *args): pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        love = parse_qs(url.query).get("love", ["TROY"])[0]
        if url.path not in ("/api/v2/ilove.svg", "/api/v3/ilove.svg") or MODE == "patched":
            return self._send(404, "Unsupported API command: ilove.svg", "text/plain; charset=utf-8")
        if MODE == "other":
            # Some other badge service echoing the value: not the Netdata picture.
            return self._send(200, '<svg xmlns="http://www.w3.org/2000/svg"><text><%s</text></svg>' % love[1:], "image/svg+xml")
        self._send(200, '<svg viewBox="0 0 1168 500" xmlns="http://www.w3.org/2000/svg">\n'
                        '    <text x="50" y="438" font-family="IBM Plex Sans" font-weight="bold" font-size="250" fill="white" '
                        'textLength="1068" lengthAdjust="spacingAndGlyphs">%s</text>\n</svg>' % love, "image/svg+xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
