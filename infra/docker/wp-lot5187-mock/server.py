#!/usr/bin/env python3
"""WordPress plugin mock of lot 5187.

W_PLUGIN   widget-bundle or fs-inquiry
W_MODE     vuln or patched
W_PREFIX   directory WordPress lives under (default "")
W_VARIANT  "" default; "other" the readme belongs to another plugin; "echo" a catch-all echoing
           every request; (widget-bundle) "nowidget" the login widget is not shown
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("W_PLUGIN", "widget-bundle")
VULN = os.environ.get("W_MODE", "patched") == "vuln"
PREFIX = os.environ.get("W_PREFIX", "")
VARIANT = os.environ.get("W_VARIANT", "")

SLUGS = {"widget-bundle": "wp-widget-bundle", "fs-inquiry": "fs-product-inquiry"}


def readme():
    if VARIANT == "other":
        return "=== Another Plugin ===\nContributors: someone\nVersion: 1.0\n"
    if PLUGIN == "fs-inquiry":
        return "=== FS Product Inquiry ===\nStable tag: 4.3\nVersion: %s\n" % ("1.1.2" if VULN else "1.1.3")
    return "=== Widget Bundle ===\nContributors: Devnath Verma\nStable tag: 1.0.0\nVersion: %s\n" % (
        "2.0.0" if VULN else "2.0.1")


def login_form(value):
    # WordPress adds slashes to $_POST; 2.0.0 prints it as is.
    value = value.replace('"', '\\"')
    if not VULN:
        value = html.escape(value, quote=True)
    return ('<form method="post" action="/"><input name="login_username" type="text" '
            'class="wb4wp-form-control"\n\t\t\tvalue="%s"\n\t\t\tplaceholder="Username"/></form>' % value)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, form):
        url = urlsplit(self.path)
        if VARIANT == "echo":
            return self._send(200, "You asked for " + unquote(self.path))
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/%s/readme.txt" % SLUGS[PLUGIN]:
            return self._send(200, readme(), "text/plain")
        if path == "/":
            page = "<html><body>Blog"
            if PLUGIN == "widget-bundle" and VARIANT not in ("nowidget", "other"):
                page += login_form(form.get("login_username", [""])[0])
            return self._send(200, page + "</body></html>")
        self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
