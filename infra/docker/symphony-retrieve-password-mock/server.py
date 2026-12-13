#!/usr/bin/env python3
"""Symphony CMS mock — /login/retrieve-password/ email reflected XSS.

SYMPHONY_MODE:
  vuln     the posted email is written into the form without encoding.
  patched  the posted email is HTML-encoded.
SYMPHONY_DIR  install folder, default "/symphony".
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SYMPHONY_MODE", "patched")
DIR = os.environ.get("SYMPHONY_DIR", "/symphony")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, email):
        if MODE != "vuln":
            email = html.escape(email)
        return ("<html><body><h1>Retrieve password</h1><form method=\"post\">"
                "<input name=\"email\" value=\"%s\"><input type=\"submit\" name=\"action[reset]\" value=\"Send Email\">"
                "</form></body></html>" % email)

    def do_GET(self):
        if urlsplit(self.path).path == DIR + "/login/retrieve-password/":
            return self._send(200, self._page(""))
        self._send(404, "Not Found")

    def do_POST(self):
        if urlsplit(self.path).path != DIR + "/login/retrieve-password/":
            return self._send(404, "Not Found")
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)
        self._send(200, self._page(form.get("email", [""])[0]))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
