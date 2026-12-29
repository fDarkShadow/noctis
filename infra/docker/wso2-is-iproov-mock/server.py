#!/usr/bin/env python3
"""WSO2 Identity Server iProov sign-in page (CVE-2025-10503).

WSO2_MODE: vuln (token printed as sent), patched (encoded), other (same reflection on a page that is not an
Identity Server), echo (every parameter echoed on an unrelated page).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WSO2_MODE", "patched")

PAGE = ("<html><head><title>{title}</title></head><body>"
        "<iproov-me token='{token}'></iproov-me></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>WSO2 Identity Server " + unquote(url.query) + "</body></html>")
        elif url.path == "/authenticationendpoint/iproovlogin.jsp":
            token = parse_qs(url.query).get("verifyToken", [""])[0]
            title = "Some Other Product" if MODE == "other" else "WSO2 Identity Server"
            self._send(200, PAGE.format(title=title, token=html.escape(token) if MODE == "patched" else token))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
