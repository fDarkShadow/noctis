#!/usr/bin/env python3
"""WordPress + Multilang Contact Form mock (CVE-2025-22795).

MCF_MODE: vuln (form echoes the name field unescaped), patched (escaped),
          noform (readme only, no page carries the form).
MCF_VERSION: version announced by the plugin readme.
MCF_PRODUCT: name in the readme title (another product must stay clean).
MCF_PREFIX: directory WordPress lives under (e.g. /blog).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MCF_MODE", "patched")
VERSION = os.environ.get("MCF_VERSION", "1.6" if MODE == "vuln" else "1.7")
PREFIX = os.environ.get("MCF_PREFIX", "")
NONCE = "0a1b2c3d4e"
PRODUCT = os.environ.get("MCF_PRODUCT", "Multilang Contact Form")
README = f"=== {PRODUCT} ===\nContributors: noctis\nVersion: {VERSION}\nStable tag: trunk\n"


def form(name):
    return (f'<div class="contactform"><form action="{PREFIX}/contact/" method="post">'
            f'<input type="hidden" id="mlcf_form" name="mlcf_form" value="{NONCE}" />'
            f'<input name="mlcf_name" id="mlcf_name" value="{name}" type="text" />'
            '<input type="hidden" name="mlcf_stage" value="process" /></form></div>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX + "/wp-content/plugins/multilang-contact-form/readme.txt":
            self._send(200, README, "text/plain")
        elif path == "/" or path == PREFIX + "/":
            self._send(200, f'<html><body><a href="{PREFIX}/contact/">Contact</a></body></html>')
        elif path == PREFIX + "/contact/" and MODE != "noform":
            self._send(200, "<html><body>" + form(" ") + "</body></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        fields = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if self.path != PREFIX + "/contact/" or MODE == "noform":
            return self._send(404, "Not found", "text/plain")
        if fields.get("mlcf_form") != [NONCE]:
            return self._send(403, "Forbidden", "text/plain")
        # A message would be sent here: the test must never trigger it.
        if "mlcf_stage" in fields:
            return self._send(500, "mail sent", "text/plain")
        name = fields.get("mlcf_name", [""])[0]
        if MODE != "vuln":
            name = html.escape(name, quote=True)
        self._send(200, "<html><body>" + form(name) + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
