#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XCALLY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if url.path != "/login":
            code, body = 404, "<h1>Not found</h1>"
        else:
            value = query.get("failureMessage", [""])[0]
            if MODE == "patched":
                value = html.escape(value, quote=True)
            head = "<title>Sign in</title>" if MODE == "other" else "<title>XCALLY Motion - Login</title>"
            code, body = 200, f'<html><head>{head}</head><body><input value="{value}"></body></html>'
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
