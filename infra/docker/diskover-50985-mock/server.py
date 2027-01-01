#!/usr/bin/env python3
"""diskover-web CE (CVE-2025-50985). Modes (DISKOVER_MODE): vuln (login required, 2.3.0), open (login disabled, marker
reflected raw), escaped (login disabled, escaped, 2.4.0), patched (login required, 2.4.0), other (another product echoing
the query)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DISKOVER_MODE", "patched")
VERSION = os.environ.get("DISKOVER_VERSION", "2.3.0" if MODE in ("vuln", "open", "drop") else "2.4.0")
LOGIN = ('<html><head><title>diskover ce &mdash; Login</title></head><body>'
         '<p class="version">v%s community edition (ce)</p></body></html>')
FORM = '<input class="form-control input-sm" name="maxindex" id="maxindex" value="%s">'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        value = parse_qs(url.query).get("maxindex", [""])[0]
        if MODE == "other":
            self._send(200, "<html><title>Login</title><body>%s</body></html>" % (FORM % value))
        elif url.path == "/login.php":
            self._send(200, LOGIN % VERSION)
        elif url.path == "/selectindices.php" and MODE == "drop":
            self.close_connection = True
        elif url.path == "/selectindices.php" and MODE == "open":
            self._send(200, FORM % value)
        elif url.path == "/selectindices.php" and MODE == "escaped":
            self._send(200, FORM % html.escape(value, quote=True))
        elif url.path == "/selectindices.php":
            self._send(302, "", headers=[("Location", "login.php")])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
