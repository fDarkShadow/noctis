#!/usr/bin/env python3
"""Ilevia EVE X1 index.php error parameter. EVE_MODE: vuln (raw), patched (HTML-encoded), other (raw, not EVE)."""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EVE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/login/login.php":
            title = "Router Login" if MODE == "other" else "EVE Login"
            return self._send(200, "<html><head><title>%s</title></head><body><form method=post>"
                              "<input name=\"userid\"><input type=password name=\"passwd\"></form></body></html>" % title)
        if url.path == "/index.php":
            error = parse_qs(url.query).get("error", [""])[0]
            if MODE == "patched":
                error = html.escape(error, quote=True)
            return self._send(200, "<html><body><div class=\"error\">%s</div></body></html>" % error)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
