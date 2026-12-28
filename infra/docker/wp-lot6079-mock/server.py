#!/usr/bin/env python3
"""Instant Appointment reflected XSS (CVE-2025-23672).

LOT6079_PLUGIN=ia serves the plugin; "echo" is an unrelated server that prints every parameter back unescaped,
which no feed may report. LOT6079_MODE: vuln prints the parameter raw and announces the affected release;
patched escapes it and announces a later one; escaped escapes it but still announces the affected release;
noprobe has no listing page.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT6079_MODE", "patched")
PLUGIN = os.environ.get("LOT6079_PLUGIN", "")
VERSION = "1.3" if MODE == "patched" else "1.2"
README_PATH = "/wp-content/plugins/instant-appointment/readme.md"
README = f"## Instant Appointment\n\n* Contributors: x\n* Stable tag: {VERSION}\n"


def slashes(value):
    return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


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
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        out = (lambda v: v) if MODE == "vuln" else (lambda v: html.escape(v, quote=True))
        if PLUGIN == "ia" and url.path == README_PATH:
            self._send(200, README, "text/plain")
        elif PLUGIN == "ia" and MODE != "noprobe" and url.path == "/" and q.get("post_type") == "annonce":
            value = out(slashes(q.get("date-range", "")))
            self._send(200, '<div class="ia-listing-search-form"><input type="text" name="ia-filter-date_annonce" '
                       'class="form-control " value="' + value + '" id="ia-filter-date_annonce"></div>')
        elif PLUGIN == "echo":
            self._send(200, "<html><body>" + " ".join(q.values()) + "</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
