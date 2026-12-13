#!/usr/bin/env python3
"""OPAC KpwinSQL zaznam.php mock. OPK_MODE: vuln (quote in detail_num prints an InterBase error echoing the value) |
patched (no error) | echo (the error on every zaznam.php request -> the quote-free control suppresses it) |
other (404). OPK_DIR: install folder, default /opac."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("OPK_MODE", "patched")
DIR = os.environ.get("OPK_DIR", "/opac")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other" or u.path != DIR + "/zaznam.php":
            return self._send(404, "Not found")
        v = (parse_qs(u.query).get("detail_num") or [""])[0]
        if MODE == "echo" or (MODE == "vuln" and "'" in v):
            return self._send(200, "<html><body>Dynamic SQL Error SQL error code = -104 Token unknown - line 1, column 40 %s KPWIN OPACSQL</body></html>" % v)
        self._send(200, "<html><body>Record %s not found</body></html>" % v.replace("<", "&lt;"))

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
