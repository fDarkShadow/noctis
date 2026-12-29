#!/usr/bin/env python3
import html
import os
from urllib.parse import parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("ECOMMERCE_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, template, value):
        # "other" reflects like the vulnerable build but is not the Electric-Shop project
        title = "Other shop" if MODE == "other" else "Electric-Shop"
        if MODE not in ("vuln", "other"):
            value = html.escape(value)
        self._send(200, "<title>%s</title>" % title + template % value)

    def do_GET(self):
        if self.path == "/signup.php" and MODE != "other":
            return self._send(200, '<title>Electric-Shop</title><form action="includes/signup.inc.php" method="post">')
        if self.path.startswith("/index.php/"):
            return self._page('<form action="%s " method="post">', unquote(self.path))
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path == "/search.php":
            value = parse_qs(body).get("search", [""])[0]
            return self._page("<h3>Search:%s</h3>", value)
        if self.path != "/includes/signup.inc.php":
            return self._send(404, "Not found")
        injected = "UNION+SELECT" in body and "WHERE+1337%3D1337--" in body
        if MODE == "catchall" or (injected and MODE in ("vuln", "other")):
            return self._send(302, location="../signup.php?error=emailAlreadytaken")
        self._send(302, location="../signup.php?error=emptyInput")

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
