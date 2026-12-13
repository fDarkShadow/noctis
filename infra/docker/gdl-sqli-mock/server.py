#!/usr/bin/env python3
"""Ganesha Digital Library publisher.php mock. GDL_MODE: vuln (a quote in id gives the MySQL syntax error quoting the value),
patched (id cast), alwayserror (every publisher.php request prints a syntax error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("GDL_MODE", "patched")
HOME = (b"<html><head><title>Welcome - ACME Digital Library -  GDL</title></head>"
        b"<body>Powered by <a href=\"#\">KBPublisher</a> >KBPublisher<</body></html>")


def err(v):
    return ("<html><body><b>PublisherID:</b> >PublisherID:</ >You have an error in your SQL syntax near '%s' at line 1"
            "</body></html>" % v).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/index.php":
            return self._send(200, HOME)
        if u.path == "/publisher.php":
            v = (parse_qs(u.query).get("id") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and v.startswith("'")):
                return self._send(200, err(v))
            return self._send(200, b"<html><body>Publisher 1</body></html>")
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
