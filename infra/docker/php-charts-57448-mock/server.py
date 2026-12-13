#!/usr/bin/env python3
"""PHP-Charts 1.0 mock — wizard/url.php GET parameter NAME evaluated as PHP (CVE-2013-10070).

Vuln: a parameter named ${print("<TAG>".(<a>*<b>))} prints the tag and the product
(the only expression emulated; ${phpinfo()} prints a phpinfo title). Patched: the
names are ignored. Reflect (PCHARTS_MODE=reflect): honeypot echoing the raw query.
PCHARTS_DIR = install directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("PCHARTS_MODE", "patched")
BASE = os.environ.get("PCHARTS_DIR", "").rstrip("/")
PRINT_RE = re.compile(r'\$\{print\("([A-Za-z]+)"\.\((\d+)\*(\d+)\)\)\}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        sp = urlsplit(self.path)
        if sp.path != BASE + "/wizard/url.php":
            self._send(404, "Not found")
            return
        q = unquote(sp.query)
        out = ""
        if MODE == "reflect":
            out = q
        elif MODE == "vuln":
            for tag, a, b in PRINT_RE.findall(q):
                out += tag + str(int(a) * int(b))
            if "${phpinfo()}" in q:
                out += "<title>phpinfo()</title>"
        self._send(200, "<html><head><title>PHP-Charts Wizard</title></head><body>%s"
                        "<form action=\"index.php\"></form></body></html>" % out)

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
