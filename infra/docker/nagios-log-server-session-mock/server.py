#!/usr/bin/env python3
"""Nagios Log Server <= 1.4.1 mock: a CodeIgniter-style signed session cookie (HMAC-SHA1 keyed with the hex SHA1 of the
server address) is accepted on POST <dir>/index.php/dashboard/dashlet.

NLS_MODE: vuln (valid signed session -> 200, anything else -> 302 to login), patched (always 302 to login),
acceptall (every request answers 200 -> the wrong-signature control must stop it), other (no product mention).
NLS_HOST: address used as the signing key, default 127.0.0.1. NLS_DIR: install folder, default /nagioslogserver."""
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("NLS_MODE", "patched")
HOST = os.environ.get("NLS_HOST", "127.0.0.1")
DIR = os.environ.get("NLS_DIR", "/nagioslogserver")
KEY = hashlib.sha1(HOST.encode()).hexdigest().encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p.rstrip("/") == DIR.rstrip("/") or p == DIR + "/index.php/login":
            title = "Login" if MODE == "other" else "Nagios Log Server"
            return self._send(200, "<html><head><title>%s</title></head><body>%s login</body></html>" % (title, title))
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if urlsplit(self.path).path != DIR + "/index.php/dashboard/dashlet":
            return self._send(404, "Not found")
        if MODE == "acceptall":
            return self._send(200, "<div>dashlet</div>")
        if MODE in ("vuln", "other"):
            c = unquote(self.headers.get("Cookie") or "")
            sess, sig = c[:-40], c[-40:]
            good = hmac.new(KEY, sess.encode(), hashlib.sha1).hexdigest()
            if sess.startswith("a:12:{") and 'ls_logged_in";i:1;' in sess and hmac.compare_digest(good, sig):
                return self._send(200, "<div>dashlet</div>")
        self._send(302, "", [("Location", DIR + "/index.php/login")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
