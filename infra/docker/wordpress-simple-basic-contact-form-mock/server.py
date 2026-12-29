#!/usr/bin/env python3
# Simple Basic Contact Form. Modes: vuln, patched, noform (vulnerable release, form on no page),
# escaped (vulnerable release number, but the field is escaped), other.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SBCF_MODE", "patched")
VERSION = "20260101" if MODE == "patched" else "20250114"
README = "=== Simple Basic Contact Form ===\nStable tag: %s\n" % VERSION


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self, email):
        if MODE in ("patched", "escaped"):
            email = html.escape(email)
        return ('<html><body><form method="post"><input class="scf_error" name="scf_email" id="scf_email" '
                'type="text" value="%s" placeholder="Your Email" /><input type="hidden" name="scf-key" '
                'value="process"></form></body></html>' % email)

    def _handle(self, email):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(404, "Not Found")
        if path == "/wp-content/plugins/simple-basic-contact-form/readme.txt":
            return self._send(200, README, "text/plain")
        if path == "/":
            return self._send(200, '<html><body><a href="/write-to-us/">Write to us</a></body></html>')
        if path == "/write-to-us/" and MODE != "noform":
            return self._send(200, self._form(email))
        self._send(404, "Not Found")

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        post = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        # The form is only redrawn with the submitted value when scf-key is sent; WordPress adds slashes.
        email = post.get("scf_email", [""])[0] if post.get("scf-key") else ""
        self._handle(email.replace('"', '\\"'))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
