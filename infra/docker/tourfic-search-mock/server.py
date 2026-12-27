#!/usr/bin/env python3
"""Tourfic travel search form (CVE-2024-29137).

The home page renders the adults field of the [tf_search_form] shortcode. vuln (2.11.7) writes the value
slashed as WordPress does and unescaped; patched (2.11.8) renders a fixed read-only 1.
TOURFIC_PAGE=noform: no page shows the form. TOURFIC_PAGE=other: a form that reflects, without Tourfic.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("TOURFIC_MODE", "patched") == "vuln"
PAGE = os.environ.get("TOURFIC_PAGE", "form")
VERSION = "2.11.7" if VULN_MODE else "2.11.8"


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
        if url.path == "/wp-content/plugins/tourfic/readme.txt" and PAGE != "other":
            return self._send(200, f"=== Tourfic ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n", "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        value = parse_qs(url.query).get("adults", ["1"])[0]
        value = value.replace("\\", "\\\\").replace('"', '\\"')
        plugin = "other-booking" if PAGE == "other" else "tourfic"
        head = f"<html><head><link href='/wp-content/plugins/{plugin}/assets/app/css/style.css'></head><body>"
        form = ""
        if PAGE != "noform":
            form = ('<div id="tf-booking-search-tabs"><input type="number" name="adults" id="adults" min="1" ' +
                    (f'value="{value}"></div>' if VULN_MODE else 'value="1" readonly></div>'))
        self._send(200, head + form + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
