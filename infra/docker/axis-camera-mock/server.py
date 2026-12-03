#!/usr/bin/env python3
"""Axis network camera mock — `.srv` authorization bypass (CVE-2018-10661).

vuln        the authorization check sees `/index.html/<x>.srv` as a request
            for the world-readable index.html, and the `.srv` handler
            (/bin/ssid) still processes it: any action answers 303 to the
            caller's `return_page`. Other `.srv` paths require credentials.
patched     June 2018 fixed firmware: every `.srv` path requires
            credentials (401 Digest), including `/index.html/<x>.srv`.
redirector  TN helper: a page that 303s to `return_page` on any path without
            any authorization — the feed's control request must veto it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AXIS_MODE", "patched")

HOME = (
    "<!DOCTYPE html><html><head>"
    "<meta name=\"author\" content=\"Axis Communications AB\">"
    "<title>AXIS</title></head><body>"
    "<script>window.location.href='/view/viewer_index.shtml';</script>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _unauthorized(self):
        self._send(401, "<html><body><h1>401 Unauthorized</h1></body></html>",
                   extra={"WWW-Authenticate": 'Digest realm="AXIS_ACCC8E000000", '
                          'nonce="00000000", qop="auth"'})

    def _ssid(self, form):
        # /bin/ssid: whatever the action, it redirects to return_page.
        page = form.get("return_page", [""])[0]
        if not page:
            self._send(400, "Bad request")
            return
        self._send(303, "", extra={"Location": page})

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1") if length else ""
        form = parse_qs(raw)
        form.update(parse_qs(urlsplit(self.path).query))
        return form

    def _handle(self):
        path = urlsplit(self.path).path
        form = self._form() if self.command == "POST" else parse_qs(urlsplit(self.path).query)
        if path.endswith(".srv"):
            if MODE == "redirector":
                self._ssid(form)
            elif MODE == "vuln" and path.startswith("/index.html/"):
                self._ssid(form)
            else:
                self._unauthorized()
        elif path in ("/", "/index.html"):
            self._send(200, HOME)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
