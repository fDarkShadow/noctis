#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("MICROWEBER_MODE", "patched")
VULN_MODE = MODE == "vuln"
# "catchall": passes the product check but returns a passwd file to every request.
# "direct": web server rewrites /userfiles/ to the front controller; "index": only the index.php form reaches it
ROUTE = os.environ.get("MICROWEBER_ROUTE", "direct")

# /search (CVE-2024-40101). MICROWEBER_TEMPLATE: "big" copies the keywords into a module tag, "default" does not.
# Vulnerable mode keeps the injected attribute, patched mode drops it.
TEMPLATE = os.environ.get("MICROWEBER_TEMPLATE", "big")
RELEASE = "2.0.15" if VULN_MODE else "2.0.16"
HEAD = ('<meta name="generator" content="Microweber" />'
        f'<script src="/apijs_combined?mwv={RELEASE}"></script>')

PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "mw.settings = {};\n" + PASSWD, "text/plain")
        if url.path == "/":
            return self._send(200, HEAD)
        if url.path == "/search":
            term = parse_qs(url.query).get("keywords", [""])[0]
            if TEMPLATE != "big":
                return self._send(200, HEAD + '<div class="mw-search"></div>')
            attrs = term if VULN_MODE else term.split('"')[0] + '"'
            if VULN_MODE:
                attrs += '"'
            return self._send(200, HEAD + "<div class=' module module-posts ' id='module-posts' limit=\"18\"   "
                              f'keyword="{attrs}   data-type="posts"  >')
        base = url.path[len("/index.php"):] if url.path.startswith("/index.php/") else url.path
        if base == "/apijs_settings" and (ROUTE == "direct" or url.path != base):
            return self._send(200, "mw.settings = {};", "application/javascript")
        prefix = "/userfiles/" if ROUTE == "direct" else "/index.php/userfiles/"
        if url.path.startswith(prefix):
            target = parse_qs(url.query).get("path", [""])[0]
            if VULN_MODE and target.endswith("../etc/passwd"):
                return self._send(200, PASSWD, "text/plain")
        self._send(404, "<!doctype html><title>Page Not Found</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
