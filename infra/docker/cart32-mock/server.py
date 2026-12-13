#!/usr/bin/env python3
"""Mock for CVE-2004-0675 — Cart32 (cart32.exe / c32web.exe) GetLatestBuilds XSS.

<CART32_DIR>/cart32.exe/GetLatestBuilds?cart32=<v> and the same under c32web.exe
(CART32_DIR defaults to /cgi-bin).
CART32_MODE=vuln: the cart32 value is printed in the page as sent (URL-decoded, unescaped).
patched: the value is HTML-escaped. reflect: the raw (percent-encoded) query string is
echoed instead, as a page that prints the request line would. echo: any path answers 200 and
prints the raw and URL-decoded request line (a blanket reflector; the control request
exposes it). Anything else: 404.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CART32_MODE", "patched")
BASE = os.environ.get("CART32_DIR", "/cgi-bin").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<pre>%s\n%s</pre>" % (self.path, urllib.parse.unquote(self.path)))
        if u.path not in (BASE + "/cart32.exe/GetLatestBuilds", BASE + "/c32web.exe/GetLatestBuilds"):
            return self._send(404, "Not found")
        val = urllib.parse.parse_qs(u.query).get("cart32", [""])[0]
        if MODE == "vuln":
            shown = val
        elif MODE == "reflect":
            shown = u.query
        else:
            shown = html.escape(val)
        self._send(200, "<html><body><h1>Cart32 latest builds</h1><p>No build found for: %s</p></body></html>" % shown)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
