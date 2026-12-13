#!/usr/bin/env python3
"""MailEnable webmail ForgottenPassword.aspx Username XSS mock (CVE-2012-0389).

MAILENABLE_MODE: vuln (Username printed unencoded in a script block) | patched (HTML-encoded) |
echo (honeypot: every path prints every query value unencoded, no MailEnable page)
MAILENABLE_BASE: install base in front of /Mondo/..., default "" (web root)
Like ASP.NET, the page also prints the raw query string HTML-encoded in the form action.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MAILENABLE_MODE", "patched")
BASE = os.environ.get("MAILENABLE_BASE", "").rstrip("/")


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

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != BASE + "/Mondo/lang/sys/ForgottenPassword.aspx":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        user = params.get("Username", "")
        if MODE != "vuln":
            user = html.escape(user)
        self._send(200, "<html><head><title>MailEnable Webmail - Forgotten password</title></head><body>"
                        "<form method=\"post\" action=\"%s?%s\"></form>"
                        "<script>var u = '%s';</script></body></html>"
                        % (parts.path.rsplit("/", 1)[-1], html.escape(parts.query), user))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
