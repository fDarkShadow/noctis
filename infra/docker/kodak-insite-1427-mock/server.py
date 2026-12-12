#!/usr/bin/env python3
"""Kodak InSite login.aspx Language script injection mock (CVE-2011-1427).

INSITE_MODE:
  vuln     /Pages/login.aspx copies Language raw into an inline JavaScript string
  patched  Language is HTML- and JavaScript-escaped
  echo     honeypot without any InSite page: every path prints the raw query string
Like ASP.NET, the page also prints the query string HTML-encoded in <form action>.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("INSITE_MODE", "patched")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path.lower() != "/pages/login.aspx":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        lang = parse_qs(parts.query, keep_blank_values=True).get("Language", ["en"])[0]
        if MODE != "vuln":
            lang = html.escape(lang)
        action = html.escape("login.aspx" + ("?" + unquote(parts.query) if parts.query else ""))
        self._send(200, "<html><head><title>Kodak InSite - Login</title></head><body>"
                        '<form method="post" action="%s"><input name="user"></form>'
                        "<script>function help(){ window.open('help.aspx?Language=%s'); }</script>"
                        "</body></html>" % (action, lang))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
