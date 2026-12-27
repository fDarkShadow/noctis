#!/usr/bin/env python3
"""Mock of the Laravel debug error page (CVE-2024-13918 request parameters, CVE-2024-13919 route parameters).

LARAVEL_XSS_MODE: vuln (11.35.1, values printed raw), patched (11.36.0, HTML-encoded), own_error_page (the application's
own 405/500 views, which echo nothing), reflect_all (a non-Laravel server echoing everything raw).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LARAVEL_XSS_MODE", "patched")
VERSION = "11.35.1" if MODE == "vuln" else "11.36.0"


def debug_page(block):
    if MODE == "patched":
        block = html.escape(block)
    return ("<!DOCTYPE html><html><head><title>Laravel</title></head><body>"
            f"<span>PHP 8.3.6 \u2014 Laravel {VERSION}</span><pre><code>{block}</code></pre></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _error(self, code, block):
        if MODE == "reflect_all":
            self._send(code, f"<html><body>Bad request: {block}</body></html>")
        elif MODE == "own_error_page":
            self._send(code, "<html><body>Something went wrong.</body></html>")
        else:
            self._send(code, debug_page(block))

    def do_PATCH(self):
        items = parse_qsl(urlsplit(self.path).query, keep_blank_values=True)
        body = ",\n".join(f'    "{k}": "{v}"' for k, v in items)
        self._error(405, "{\n" + body + "\n}")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path.startswith("/storage/") and "signature%5B%5D=" in u.query:
            value = unquote(u.path[len("/storage/"):]).replace("\\", "\\\\").replace('"', '\\"')
            self._error(500, '{\n    "path": "' + value + '"\n}')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
