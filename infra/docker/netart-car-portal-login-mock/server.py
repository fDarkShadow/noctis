#!/usr/bin/env python3
"""NetArt Media Car Portal loginaction.php mock. CARP_MODE: vuln (injected login redirects to DEALERS/index.php,
wrong login to index.php), patched (always index.php), acceptall (every login redirects to the dealer area)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("CARP_MODE", "patched")
HOME = b'<html><body><a href="http://www.netartmedia.net">">Car Portal<</a></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, loc=None):
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/autoportal1/index.php":
            return self._send(200, HOME)
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        d = parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)
        if self.path != "/autoportal1/loginaction.php":
            return self._send(404, b"Not found")
        e = (d.get("Email") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and "'or'" in e):
            return self._send(302, b"", "DEALERS/index.php")
        self._send(302, b"", "index.php?error=1")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
