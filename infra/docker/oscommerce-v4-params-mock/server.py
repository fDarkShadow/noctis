#!/usr/bin/env python3
"""Mock of the osCommerce v4 currency switcher: query parameter names are written back into its links."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OSCOMMERCE_V4_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/watch/en/about-us":
            code, body = 404, "<h1>Not found</h1>"
        else:
            params = []
            for pair in url.query.split("&"):
                name, _, value = pair.partition("=")
                name = unquote(name)
                # The real product drops names holding angle brackets from these links.
                if not name or "<" in name or ">" in name:
                    continue
                if MODE == "patched":
                    name = html.escape(name, quote=True)
                params.append(f"{name}={value}")
            generator = "" if MODE == "other" else '<meta name="generator" content="osCommerce 4.0">'
            link = "/watch/EUR/about-us" + ("?" + "&".join(params) if params else "")
            code = 200
            body = f'<html><head>{generator}<title>About us</title></head><body><a class="select-link" href="{link}">EUR</a></body></html>'
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
