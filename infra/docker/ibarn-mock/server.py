#!/usr/bin/env python3
# zhimengzhe iBarn html/pay.php (CVE-2024-38469).
# IBARN_MODE: vuln encodes < > & only (ENT_NOQUOTES), patched also encodes quotes.
# IBARN_VARIANT: other = the same reflection on a page that is not iBarn; php8 = the page stops before the field.
# IBARN_PREFIX: directory the application lives under.
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("IBARN_MODE", "patched")
VARIANT = os.environ.get("IBARN_VARIANT", "")
PREFIX = os.environ.get("IBARN_PREFIX", "")
TITLE = "Other shop" if VARIANT == "other" else "iBarn"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PREFIX + "/html/pay.php":
            return self.reply(404, "Not found")
        head = f"<!DOCTYPE html><html><head>\n    <title>{TITLE}</title>\n</head><body>"
        if VARIANT == "php8":
            return self.reply(200, head + "<b>Fatal error</b>: Uncaught Error: Undefined constant")
        value = escape(parse_qs(url.query).get("search", [""])[0], quote=MODE != "vuln")
        self.reply(200, head + f'<input type="text" class="form-control" id="search" name="search" value="{value}"></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
