#!/usr/bin/env python3
"""WordPress mock: bbPress Notify, WP Directory Kit, MakeCommerce, ARForms readmes and the Counterpoint search page.

MOCK_MODE = <vuln|patched|echo>-<product>. "echo" is a catch-all that answers every path with another product.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-counterpoint").partition("-")

READMES = {
    "bbpnotify": ('/wp-content/plugins/bbpress-notify-nospam/readme.txt', '=== bbPress Notify (No-Spam) ===', '2.18.3', '2.18.4'),
    "wdk": ('/wp-content/plugins/wpdirectorykit/README.txt', '=== WP Directory Kit ===', '1.3.5', '1.3.6'),
    "makecommerce": ('/wp-content/plugins/makecommerce/README.txt', '=== MakeCommerce for WooCommerce ===', '3.5.1', '3.5.2'),
    "arforms": ('/wp-content/plugins/arforms-form-builder/readme.txt', '=== Contact Form, Survey & Popup Form Plugin for WordPress -  ARForms Form Builder ===', '1.6.7', '1.6.8'),
}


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
        if PRODUCT == "counterpoint":
            term = parse_qs(url.query).get("s", [""])[0]
            if url.path != "/":
                self._send(404, "Not found")
                return
            # "echo" reflects the term raw too, but from another theme
            theme = "twentyten" if MODE == "echo" else "counterpoint"
            if MODE == "patched":
                term = html.escape(term)
            self._send(200, f'<html><head><link href="/wp-content/themes/{theme}/library/css/style.css"></head>'
                            f"<body><h2>Search Results For: {term}</h2></body></html>")
            return
        path, head, last, fixed = READMES[PRODUCT]
        if MODE == "echo":
            self._send(200, "=== Some Other Plugin ===\nStable tag: 0.1\n", "text/plain")
        elif url.path == path:
            version = last if MODE == "vuln" else fixed
            self._send(200, f"\ufeff{head}\r\nContributors: x\r\nStable tag: {version}\r\n", "text/plain; charset=UTF-8")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
