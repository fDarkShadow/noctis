#!/usr/bin/env python3
"""PHP-Fusion 9.03.50 mock — CVE-2020-24949 (downloads.php cat_id PHP code injection).

vuln:    with "Allow PHP Execution" on, cat_id is evaluated as PHP, so the
         complex-syntax interpolation ${print(md5(N))} prints md5(N) into the
         page (emulated for the integer-argument print/md5 form the feed sends).
patched: 9.03.60 only accepts a numeric cat_id; anything else is reflected
         HTML-escaped in the "category not found" page, never evaluated.
"""
import hashlib
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("PHPFUSION_MODE", "patched") == "vuln"
ENDPOINT = "/infusions/downloads/downloads.php"
PRINT_MD5 = re.compile(r"^\$\{print\(md5\((\d+)\)\)\}$")

PAGE = (
    "<!DOCTYPE html><html><head><title>PHP-Fusion Powered Website - Downloads</title>"
    "<meta name='generator' content='PHP-Fusion 9.03.50'></head><body>"
    "<div class='panel'>{content}</div>"
    "<footer>Powered by <a href='https://www.php-fusion.co.uk'>PHP-Fusion</a></footer>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != ENDPOINT:
            self._send(404, "Not found", "text/plain")
            return
        cat_id = parse_qs(url.query).get("cat_id", [""])[0]
        if cat_id.isdigit():
            self._send(200, PAGE.format(content="<h3>Category %s</h3><p>No downloads.</p>" % cat_id))
            return
        evaluated = ""
        if VULN_MODE:
            m = PRINT_MD5.match(cat_id)
            if m:
                # PHP evaluates ${print(md5(N))}: md5 of the integer's decimal string.
                evaluated = hashlib.md5(m.group(1).encode()).hexdigest()
        if evaluated:
            self._send(200, evaluated + PAGE.format(content="<h3>Downloads</h3>"))
        else:
            self._send(200, PAGE.format(
                content="<p>Download category %s was not found.</p>" % html.escape(cat_id)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
