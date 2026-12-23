#!/usr/bin/env python3
"""SPIP X-Spip-Filtre code injection (CVE-2026-77647, CVE-2026-77806), as observed on real SPIP.

SPIP_VERSION  4.4.19 honours a "<?php header(...) ?>" block in a request value, 4.4.20 a header() line after a
              line break, 4.4.21 neither. Announced in Composed-By.
SPIP_MODE     patched: the injection is never honoured
SPIP_FILTERED "1": injection dropped by a filtering proxy, version still announced
SPIP_PREFIX   directory SPIP lives under
SPIP_OTHER    "1": another application
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN = os.environ.get("SPIP_MODE", "patched") == "vuln"
VERSION = os.environ.get("SPIP_VERSION", "4.4.21")
FILTERED = os.environ.get("SPIP_FILTERED", "") == "1"
PREFIX = os.environ.get("SPIP_PREFIX", "")
OTHER = os.environ.get("SPIP_OTHER", "") == "1"
CHAIN = 'header("X-Spip-Filtre: intval|_request|md5");'
FORMS = {
    "4.4.19": re.compile(r"<\?php\s+" + re.escape(CHAIN) + r"\s*\?>"),
    "4.4.20": re.compile(r"\n" + re.escape(CHAIN) + r"\n"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if OTHER or url.path != PREFIX + "/spip.php":
            return self._send(404, "<html><body>Not found</body></html>")
        composed = [("Composed-By", "SPIP %s @ www.spip.net" % VERSION)]
        params = parse_qsl(url.query, keep_blank_values=True)
        form = FORMS.get(VERSION)
        if VULN and not FILTERED and form and any(form.search(v) for _, v in params):
            return self._send(200, hashlib.md5(dict(params).get("0", "").encode()).hexdigest(), composed)
        self._send(200, "<!DOCTYPE html><html><head><title>Mon site SPIP</title></head><body></body></html>", composed)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
