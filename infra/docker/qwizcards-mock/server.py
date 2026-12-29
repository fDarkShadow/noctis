#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("QWIZ_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/qwiz-online-quizzes-and-flashcards/qwiz_admin_sample_buttons.php":
            value = parse_qs(url.query).get("theme_stylesheet", [""])[0]
            if MODE == "vuln":
                return self._send(200, '<link rel="stylesheet" href="%s"><style id="qwiz_button_style"></style>' % value)
            if MODE == "escaped":
                return self._send(200, '<link rel="stylesheet" href="%s"><style id="qwiz_button_style"></style>' % html.escape(value))
            if MODE == "other":
                return self._send(200, '<link rel="stylesheet" href="%s">' % value)
        self._send(404, "Not found")   # the fixed releases no longer ship the file

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
