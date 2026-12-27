#!/usr/bin/env python3
"""Chessgame Shizzle preview page mock (CVE-2024-11446).

CHESSGAME_MODE   vuln    1.3.0: the refusal message ends with the raw cs_nonce value
                 patched 1.3.1: the refusal message alone
                 echo    catch-all that prints the raw parameter on any page, not the plugin
CHESSGAME_PREFIX optional directory WordPress lives under, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CHESSGAME_MODE", "patched")
PATH = os.environ.get("CHESSGAME_PREFIX", "") + "/wp-content/plugins/chessgame-shizzle/thirdparty/pgn4web/cs-preview-iframe.php"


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
        nonce = parse_qs(url.query).get("cs_nonce", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>You asked for: " + nonce + "</body></html>")
        if url.path != PATH:
            return self._send(404, "<html><body>Not found</body></html>")
        tail = nonce if MODE == "vuln" else ""
        self._send(200, '<!DOCTYPE html><html><head></head><body class="cs-iframe cs-iframe-extended">\n'
                        '<p class="refuse-spam-nonce"><strong>The Nonce did not validate. Please try again.'
                        + tail + "</strong></p></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
