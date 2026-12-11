#!/usr/bin/env python3
# Mock for CVE-2011-0518 — LotusCMS 3.0.x index.php "page" parameter PHP code
# injection (the value is concatenated into an eval()'d string, so a quote,
# a closing parenthesis and a ${...} expression run PHP code).
#
# LOTUSCMS_MODE
#   vuln      : page=index');${print(<a>*<b>)};#  prints the product.
#   patched   : the page value is treated as a plain page name (home page, no output).
#   reflector : echoes the raw query string in the page (a reflecting server must
#               not be reported: the product is never in the request).
# LOTUSCMS_DIR
#   folder LotusCMS is installed in, default "" (web root); other paths answer 404.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOTUSCMS_MODE", "patched")
DIR = os.environ.get("LOTUSCMS_DIR", "")
SCRIPT = DIR + "/index.php"

HOME = "<html><head><title>Home</title></head><body>LotusCMS<br/>Powered by LotusCMS MSS<br/></body></html>"
INJ = re.compile(r"^index'\);\$\{print\((\d+)\*(\d+)\)\};#$")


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
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = ""
        for kv in parts.query.split("&"):
            if kv.startswith("page="):
                page = unquote(kv[5:])
        if MODE == "reflector":
            self._send(200, HOME + "<!-- " + unquote(parts.query) + " -->")
            return
        m = INJ.match(page) if MODE == "vuln" else None
        if m:
            # eval() runs print(a*b): the product precedes the rendered page.
            self._send(200, str(int(m.group(1)) * int(m.group(2))) + HOME)
        else:
            self._send(200, HOME)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
