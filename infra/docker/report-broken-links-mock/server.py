#!/usr/bin/env python3
"""WordPress site with the Links/Problem Reporter plugin (CVE-2025-23834).

vuln:    the front page writes the request target into the plugin's inline script, as sent.
patched: the same script with the address escaped, and a readme announcing a later release.
RBL_MODE=readme  escaped front page, readme of an affected release (version fallback).
RBL_MODE=static  vulnerable, static front page: unknown arguments are redirected away, the search page is not.
RBL_MODE=other   the query is written back raw by a script that is not the plugin's.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RBL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/wp-content/plugins/report-broken-links/readme.txt" and MODE != "other":
            ver = "2.7.0" if MODE == "patched" else "2.6.0"
            self._send(200, f"=== Links/Problem Reporter ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} 13/08/2013 =\n* change\n", "text/plain")
        elif path == "/" and MODE == "static" and "s=noctis" not in self.path:
            self.send_response(301)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/":
            # WordPress adds slashes to $_SERVER: quotes come back escaped, angle brackets do not.
            link = self.path.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            if MODE in ("patched", "readme"):
                link = escape(link)
            action = "Other_Track" if MODE == "other" else "RBL_Add"
            self._send(200, "<html><head><script>\n"
                       f"var link = 'http://wp.local{link}';\n"
                       f'$.post(\'/wp-admin/admin-ajax.php\', {{action: "{action}", RBL_URL: link}});\n'
                       "</script></head><body></body></html>", "text/html")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
