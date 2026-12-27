#!/usr/bin/env python3
"""LDD Directory Lite submit page: the registration form prints the query string back (CVE-2024-54288).

LDD_MODE=vuln decodes the parameter names and prints them unescaped, as add_query_arg() output does;
patched prints them HTML-escaped. Registration is enabled in both.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN = os.environ.get("LDD_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/submit-listing/":
            self.send_error(404)
            return
        value = url.path + "?" + "&".join(k + "=" + v for k, v in parse_qsl(url.query, keep_blank_values=True))
        value += "&registered=1"
        if not VULN:
            value = html.escape(value)
        body = ('<html><body><div class="directory-lite bootstrap-wrapper">'
                '<input type="hidden" name="redirect_to" value="' + value + '">'
                "</div></body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
